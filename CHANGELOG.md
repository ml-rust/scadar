# Changelog

All notable changes to `scadar` are documented in this file.

Format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).
`scadar` uses [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- `server`: new `scadar` program that loads one YAML config for the whole site and checks it against the tag catalog, listing every problem at once. Run `scadar check-config site.yaml` before each deployment.
- `server`: signing keys and other secrets are read from an environment variable or a locked-down file instead of the config. Point the config at `env:NAME` or `file:/path` and keep the file at mode 0600.
- `server`: `scadar run --config site.yaml` runs the whole site: device polling, alarms, control, history, and an audit chain that records each start and stop and continues after a restart. Stop it with Ctrl+C or SIGTERM; it cancels open control selections and saves the latest history before exiting.
- `server`: a built-in web API serves health and readiness probes, Prometheus metrics, operator login, live values, alarm and control commands, and audit export. Point load balancers at `/healthz` and `/readyz` and scrapers at `/metrics`.
- `accounts`: web API logins come from the user store file at `auth.store_path`, read when the node starts. Create each login with `scadar add-user --config site.yaml --user NAME --role operator`, type the password on stdin, and restart the node.
- `HMI`: browsers can stream live process values over a WebSocket at `/ws` after signing in, and slow viewers are disconnected rather than delaying others. Open the socket with the session cookie or a `token` query parameter, and reconnect when it closes.
- `drivers`: Modbus TCP devices are polled on their own thread with batched reads, automatic reconnect, and per-point scaling and word order. A lost device marks its values bad and raises an alarm. Describe each device under `drivers` in the config.
- `control`: operator writes go through select-before-operate, are logged in the audit chain before they reach the device, and are confirmed by reading the value back. Writes are refused in shadow mode and from a standby node.
- `alarms`: high and low limits with deadband are evaluated live, and every alarm, acknowledgement, and shelve is recorded in the audit chain. Set limits under `alarms` in the config.
- `historian`: compression can be tuned per tag in the catalog, with site-wide defaults. Set `historian.sdt_deviation` on telemetry tags that need finer or coarser trends.
- `storage`: history and audit records are written on a separate thread and survive a database outage or a stop in the spill file, then are stored in their original order. A slow disk never delays control. No action needed.
- `security`: security events are rate-limited and sent to standard error or a syslog collector over UDP, including time sync loss, certificate expiry, and failed-login bursts. Set `siem.sink` to `stderr` or `udp:host:port`.
- `audit`: the audit chain records every server start and stop, and the stop record lists control writes cut off by the stop. No action needed.
- `failover`: two `scadar run` nodes can run as an active-standby pair. Only one node writes to the plant at a time, the standby keeps live values and takes over when the leader's lease runs out, and a stale node's writes are refused by the controller's fence register. Set `ha.mode: pair` with `peer_url`, `peer_id`, the same `peer_secret` on both nodes, and a different `priority` on each, and give every driver a `fence_register`.
- `simulator`: `scadar-sim` now runs four plant scenarios (wastewater, pump station, electrical feeder, tank farm), accepts commands, and can inject faults for testing. With `--fence-register N` it refuses writes from a stale failover node, using four registers from N. Run `scadar-sim --scenario pump-station --print-map` to see its registers.

### Changed

- `tools`: `scadar-fat` now tests a real installation: it starts `scadar-sim` and `scadar run` nodes and checks live values, alarms, audit export and tamper detection, failover fencing, setpoint control, communications loss, storage outage replay, and the live feed, and can sign its report. Replace `scadar-fat --plc ADDR` with `scadar-fat run --workdir DIR --report fat.json`, adding `--scadar` and `--sim` when the binaries are not next to `scadar-fat`.
- `catalog`: tag catalogs accept an optional `historian` block per tag; existing catalogs load unchanged. Rust users: tag catalog types no longer support exact `Eq` comparison, use `==` through `PartialEq`.
- `drivers`: Modbus values are decoded by `fieldr-modbus` 0.3, and device exception codes outside the standard list are reported instead of treated as garbled replies. No action needed.
- `audit`: failover role changes are recorded under one event type, `ha.role`, which names the old and new role, the term, and the reason. Update audit searches that look for `ha.promote` or `ha.demote`.

## [0.4.0] - 2026-12-09

### Added

- `security`: ten new security event types, including failed-login bursts, break-glass use, refused writes, clock jumps, time sync loss, and certificate expiry. Forward them to your SIEM.
- `security`: repeated identical events are rate-limited with a summary, while break-glass, clock jumps, and audit chain failures always go through. No action needed.
- `security`: time synchronisation is monitored and raises a condition when the clock drifts or loses its source. Feed it your NTP or PTP status.
- `security`: certificates are watched and reported 90, 60, 30, and 0 days before expiry. Register the certificates you want watched.
- `storage`: critical records that overflow memory are kept in a checksummed spill file on disk and survive a crash or power cut. Give the spill file a disk budget.
- `storage`: critical records are acknowledged only after they are stored, and replaying them after a restart never duplicates audit entries. No action needed.

### Changed

- `storage`: custom audit store backends must support lookup by sequence number. Implement `audit_by_sequence` if you wrote your own backend.

### Fixed

- `shadow`: `scadar-shadow` no longer hides failed database writes; it logs them and reports a count. Alert when `ingest_errors` is above zero.

## [0.3.0] - 2026-12-09

### Added

- `historian`: tags can be marked `telemetry`, `compliance`, or `soe`. Compliance and sequence-of-events tags are stored exactly as received and never compressed or dropped. Mark regulatory and event tags in the catalog.
- `storage`: when critical records cannot be stored they go to a spill instead of being lost, and a `SCADA_STORAGE_DEGRADED` condition warns operators. Show this condition on the alarm banner.
- `accounts`: passwords and break-glass tokens are hashed with Argon2id and upgraded automatically at the next login. Save the user store after logins so upgraded hashes persist.
- `accounts`: an optional FIPS mode uses PBKDF2-HMAC-SHA256 instead. Enable it where policy requires a FIPS-approved algorithm.

### Changed

- `storage`: live telemetry keeps only the latest value per tag when the queue is full, and critical records are never silently dropped. Rust users: use `push_critical` and `push_telemetry` instead of `push`, and handle a refused critical record.
- `accounts`: the user store format changed to hold modern password hashes; stores from 0.2.0 still load. Rust users: salts must be 16 to 48 bytes.

## [0.2.0] - 2026-12-09

### Added

- `alarms`: alarm management with time-limited shelving and out-of-service, flood detection, visible suppression, and alarms for bad or stale signals. Set `max_age_ms` on tags that must go stale.
- `control`: select-before-operate for field writes, with an optional second approver per tag. Set `write_policy: sbo_four_eyes` on tags that need two people.
- `control`: one gate checks every write against remote mode, signal quality, failover role, and user permissions. No action needed.
- `failover`: active-standby failover with a witness and fencing, so a stale node can never write to the field. Plan a witness for each node pair.
- `accounts`: role-based access control modelled on IEC 62443-4-2, a break-glass emergency login, and automatic read-only mode for idle sessions. Create users with the roles they need.
- `operations`: PLC heartbeat watchdog, run-hour and start counters for equipment, and a shift handover logbook. No action needed.
- `security`: security events in syslog (RFC 5424) and CEF formats for your SIEM. Point your SIEM at the output.
- `compliance`: manually entered lab results with full history of corrections, and signed effluent compliance reports. Enter lab results through the shadow web page or API.
- `HMI`: ISA-101 style process mimics from SVG, a shared symbol sheet, and efficient live updates for many viewers. Bind SVG elements to tags with `data-tag`.
- `tools`: `scadar-sim` virtual PLC, `scadar-migrate` importer for OpenSCADA exports, `scadar-shadow` read-only historian with a web view, and `scadar-fat` acceptance test suite. Start with `scadar-sim` and `scadar-shadow` to try scadar without hardware.
- `release`: each GitHub Release includes an offline source archive that builds without internet access. Build air-gapped sites from it.

### Changed

- `audit`: audit records and archive manifests are signed with Ed25519 and anchored to a site root key. Re-seal archives from 0.1.0; old manifests and databases are refused.
- `audit`: `scadar-verify` needs the site root key. Pass `--trust-root <hex>` on every run.
- `shadow`: `scadar-shadow` needs a signing key to start. Set `SCADAR_SIGNING_SEED_HEX` before starting.
- `alarms`: shelve and out-of-service always need a duration, and out-of-order timestamps are rejected. Pass a duration and monotonic times.
- `alarms`: bad or stale signals no longer raise or clear process alarms; they raise a signal-quality alarm instead. Show quality alarms on the banner.
- `HMI`: two new quality codes (sensor failure, stale) appear in live updates. Update HMI clients before upgrading the server.
- `control`: select-before-operate selections expire after at most 5 seconds. Keep `ttl_ms` between 1 and 5000.
- `catalog`: tags gain `write_policy`, default `sbo`. Rust users: `Quality::Bad` is now `Quality::BadCommFailure`.

## [0.1.0] - 2026-12-08

### Added

- `historian`: live value table with value, time, and quality per tag, and a versioned tag catalog in YAML or JSON. Write your catalog with `schema_version: 1`.
- `alarms`: ISA-18.2 alarm state machine. No action needed.
- `historian`: embedded SQLite history with swinging-door compression. No action needed.
- `audit`: tamper-evident audit chain with Merkle roots and an offline verifier, `scadar-verify`. Verify exported archives with `scadar-verify`.
- `HMI`: SVG binding checker and a compact binary format for live value updates. Validate mimics before deploying them.

[Unreleased]: https://github.com/ml-rust/scadar/compare/v0.4.0...HEAD
[0.4.0]: https://github.com/ml-rust/scadar/compare/v0.3.0...v0.4.0
[0.3.0]: https://github.com/ml-rust/scadar/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/ml-rust/scadar/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/ml-rust/scadar/releases/tag/v0.1.0
