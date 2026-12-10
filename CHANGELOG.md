# Changelog

All notable changes to `scadar` are documented in this file.

Format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).
`scadar` uses [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.22.0] - 2026-12-10

### Added

- `connectivity`: MES, historians, and Unified Namespace tools can now receive live tag values from scadar over MQTT as a Sparkplug B edge node, with birth and death certificates, rebirth on request, and bad or stale readings sent as null. Build with the `sparkplug` feature and set a `sparkplug` section with an `mqtts://` broker as shown in the operations guide.

### Fixed

- `connectivity`: the OPC UA server keeps receiving live values when WebSocket clients fill `http.max_clients`. No action needed.

## [0.21.0] - 2026-12-10

### Added

- `equipment templates`: engineers can define a pump, valve, tank, or other equipment type once with its tags, alarms, and Modbus points, then declare each piece of equipment in one line with its own addresses and limits, and every expanded item gets the usual checks. List type packs under `equipment_types`, declare instances under `equipment`, and start from the core pack shown in the operations guide.

### Fixed

- `configuration`: `check-config` now reports two alarms on the same tag, which used to pass the check and then stop the node at start. Keep one alarm per tag.

## [0.20.0] - 2026-12-10

### Added

- `operator screens`: operators can watch process graphics of tanks, pumps, and valves move with live values on a new Graphics tab, see bad-quality readings marked, and open a faceplate to check a tag and acknowledge its alarm. List SVG files under `hmi.mimics` and follow Graphics in the operations guide; the node refuses to start on unsafe content or unknown tags.

## [0.19.0] - 2026-12-10

### Added

- `sign-in`: operators can sign in with their Active Directory or LDAP password in the normal sign-in form, their directory groups decide their role, password guessing is locked out on the node, and local accounts keep working when the directory is down, with a security event for each such sign-in. Set `auth.ldap` as shown in the operations guide.

## [0.18.0] - 2026-12-10

### Added

- `operator screens`: operators can watch every tag's value, unit, quality, and last change time update live on a new Values tab, alarm changes reach the Alarms tab at once, and the header shows whether the live feed is connected. Open the Values tab after sign-in; see Operator Screens in the operations guide.

### Changed

- `web API`: `GET /api/alarms` now answers `{"alarms": [...], "rev": N}` instead of a bare list, so clients can tell when the list changed. Read the rows from the `alarms` field.

## [0.17.0] - 2026-12-10

### Added

- `operator screens`: operators with only a browser can sign in to the node, see its alarms update live with unacknowledged and high-priority alarms first, and acknowledge or shelve them as their role allows. Open the node's address in a browser; see Operator Screens in the operations guide. Rust users: `ApiBackend` gains defaulted methods the screens use.

## [0.16.0] - 2026-12-10

### Added

- `sign-in`: operators can sign in with their directory account through Keycloak, Entra ID, Okta, Authentik, or another OpenID Connect provider, their directory groups decide their role, and local accounts keep working when the provider is down, with a security event for each such sign-in. Set `auth.oidc` with `http.tls` as shown in the operations guide. Rust users: `HealthReport` gains an `auth` field, `ApiBackend` gains `oidc_begin` and `oidc_finish`, and `EngineInput` gains `DirectoryLogin` and `LoginFallback`.

## [0.15.0] - 2026-12-10

### Added

- `sign-in`: engineers and admins now sign in to the web API with a password and a six-digit code from an authenticator app, so a stolen password alone cannot change configuration or users. Before upgrading a node whose user store has engineer or admin accounts, run `scadar totp-new` for each and set `auth.users.<name>.totp`, or set `security.mfa_required_roles: []`, and remove `auth.users` entries naming missing or disabled accounts; otherwise the node refuses to start. These accounts can no longer sign in to the OPC UA server; give OPC UA clients a viewer account. Rust users: `ApiBackend::login` takes the code.

## [0.14.0] - 2026-12-10

### Added

- `web`: the web API, WebSocket feed, and operator screens can run over HTTPS (TLS 1.3), so logins, session cookies, and API tokens no longer cross the network in clear text, and the node warns before the certificate expires. Set `http.tls` with a certificate from your CA; see the operations guide. Rust users: `HttpServer::spawn_tls` serves HTTPS, and `HealthReport` gains an `http` field.

## [0.13.0] - 2026-12-10

### Changed

- `drivers`: device drivers now ship as their own crate, `scadar-drivers`, so other scadar programs can reuse them. Nothing changes for operators. Rust users: import driver types from `scadar_drivers`; the old `scadar_server` paths still work, and `SecretSource` now reports `SecretError`, which converts into `ServerError`.

## [0.12.0] - 2026-12-10

### Added

- `failover`: after a failover, acknowledged alarms stay acknowledged and shelved or out-of-service alarms stay that way, because the leader keeps the standby's alarm state in step, and health shows how far behind the standby is. Use `ha.transport: mtls` on both nodes; the operations guide shows how to check it. Rust users: `EngineInput`, `Outputs`, and `HaHealth` gain alarm state replication fields.

## [0.11.0] - 2026-12-10

### Added

- `failover`: the two nodes of a pair can talk over their own encrypted port where each node proves who it is with a certificate, so a stranger on the network cannot pose as the peer, and health shows when the peer fails that check. Set `ha.transport: mtls` with `scadar pair-certs` or your own certificates, as shown in the operations guide; existing pairs keep working unchanged. Rust users: `HaSection` and `PeerHealth` gain fields and `EngineInput` gains `PeerAuthFailure`.

## [0.10.0] - 2026-12-09

### Added

- `config`: `scadar config diff --config site.yaml --new site-new.yaml` validates a new configuration and lists each change by tag, alarm, driver, write policy, and other section, marked safe or sensitive. Run it before every change; add `--json` for tooling.
- `config`: a running node takes a new configuration without a restart: stage it, have a second engineer approve sensitive changes, and apply. Alarms keep their state, only changed drivers restart, every step is in the audit chain, and the previous configuration can be rolled back. Follow Config Reload in the operations guide. Rust users: `LoadedConfig`, `HealthReport`, `Outputs` and `EngineInput` gain reload fields.

## [0.9.0] - 2026-12-09

### Added

- `incident`: one action exports a signed incident bundle for a time window, holding the audit records and security events, configuration and catalog digests, the driver register, time sync state, and node health, and investigators can check it offline. Run `scadar incident-export` on a stopped node or call the export from the web API, then check the file with `scadar-verify`, as shown in the operations guide.

## [0.8.0] - 2026-12-09

### Added

- `history`: trends and reports can read stored history from the web API, as raw samples or as averages, minimums, maximums, totals, and data quality over fixed intervals, without slowing the running site. Query `/api/history/raw` or `/api/history/agg` with a viewer login, as shown in the operations guide.

## [0.7.0] - 2026-12-09

### Added

- `server`: OPC UA clients such as UaExpert, Ignition, or Kepware can browse, read, and subscribe to every tag with its live quality, after logging in with a scadar user. The tags are read-only. Build with `--features opcua` and set `opcua_server.enabled: true`, as shown in the operations guide.

### Changed

- `server`: the web API and the OPC UA server share one login lockout per account. Rust users: `HealthReport` gains an `opcua_server` field and `HostOptions` an `opcua_bind` field.

## [0.6.1] - 2026-12-09

### Fixed

- `storage`: during a database outage, a slow disk no longer slows the control loop or delays shutdown, and the spill file drains as soon as the database is back. Records still reach the disk before each step's control writes go out. No action needed. Rust users: `CriticalSpill` gains `append_batch` and `take_flush`, both with defaults.

## [0.6.0] - 2026-12-09

### Added

- `drivers`: OPC UA servers can feed tags through a subscription, with signed and encrypted sessions, user name login, automatic reconnect, and control writes to nodes marked writable. Build with `--features opcua` and describe the server as a `kind: opcua` driver, as shown in the operations guide.

### Changed

- `drivers`: Modbus TCP drivers still need `unit_id`, and configs load unchanged; OPC UA drivers leave it out. Rust users: `DriverSpec.unit_id` is now optional.

### Fixed

- `server`: web API error replies, such as a timed-out request, are no longer lost when the client is still sending; macOS clients saw a connection reset instead. No action needed.

## [0.5.0] - 2026-12-09

### Added

- `server`: `scadar run --config site.yaml` runs the whole site in one program: device polling, alarms, control, history, and an audit chain that records each start and stop and continues after a restart. Check the config first with `scadar check-config site.yaml`, keep secrets in `env:NAME` or a mode 0600 `file:/path`, and stop it with Ctrl+C or SIGTERM.
- `server`: a built-in web API serves health and readiness probes, Prometheus metrics, operator login, live values, alarm and control commands, audit export, and a live WebSocket feed at `/ws` for browsers. Create logins with `scadar add-user --config site.yaml --user NAME --role operator`, then point load balancers at `/healthz` and `/readyz` and scrapers at `/metrics`.
- `drivers`: Modbus TCP devices are polled on their own thread with batched reads, automatic reconnect, and per-point scaling and word order. A lost device marks its values bad and raises an alarm. Describe each device under `drivers` in the config.
- `control`: operator writes go through select-before-operate, are logged in the audit chain before they reach the device, and are confirmed by reading the value back. No action needed.
- `alarms`: high and low limits with deadband are evaluated live, and every alarm, acknowledgement, and shelve is recorded in the audit chain. Set limits under `alarms` in the config.
- `storage`: history and audit records are written on a separate thread and kept in the spill file through a database outage or a stop, then stored in their original order. A slow disk never delays control. No action needed.
- `security`: security events, including failed-login bursts, time sync loss, and certificate expiry, are rate-limited and sent to standard error or a syslog collector over UDP. Set `siem.sink` to `stderr` or `udp:host:port`.
- `failover`: two nodes can run as an active-standby pair. Only one writes to the plant at a time, the standby keeps live values and takes over when the leader's lease runs out, and a stale node's writes are refused by the controller's fence register. Set `ha.mode: pair` with the same `peer_secret` on both nodes and give every driver a `fence_register`.
- `simulator`: `scadar-sim` runs four plant scenarios (wastewater, pump station, electrical feeder, tank farm), accepts commands, injects faults, and can act as a fenced controller with `--fence-register N`. Run `scadar-sim --scenario pump-station --print-map` to see its registers.
- `security`: a security policy explains how to report a vulnerability privately and how fast fixes ship. Read `SECURITY.md` before reporting an issue.

### Changed

- `tools`: `scadar-fat` now tests a real installation, starting `scadar-sim` and `scadar run` and checking values, alarms, audit tamper detection, failover fencing, setpoints, comm loss, storage outage replay, and the live feed. Replace `scadar-fat --plc ADDR` with `scadar-fat run --workdir DIR --report fat.json`.
- `catalog`: tags accept an optional `historian` block to tune trend compression; existing catalogs load unchanged. Rust users: catalog types no longer implement `Eq`.
- `audit`: failover role changes are recorded under one event type, `ha.role`. Update audit searches that look for `ha.promote` or `ha.demote`.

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

[Unreleased]: https://github.com/ml-rust/scadar/compare/v0.22.0...HEAD
[0.22.0]: https://github.com/ml-rust/scadar/compare/v0.21.0...v0.22.0
[0.21.0]: https://github.com/ml-rust/scadar/compare/v0.20.0...v0.21.0
[0.20.0]: https://github.com/ml-rust/scadar/compare/v0.19.0...v0.20.0
[0.19.0]: https://github.com/ml-rust/scadar/compare/v0.18.0...v0.19.0
[0.18.0]: https://github.com/ml-rust/scadar/compare/v0.17.0...v0.18.0
[0.17.0]: https://github.com/ml-rust/scadar/compare/v0.16.0...v0.17.0
[0.16.0]: https://github.com/ml-rust/scadar/compare/v0.15.0...v0.16.0
[0.15.0]: https://github.com/ml-rust/scadar/compare/v0.14.0...v0.15.0
[0.14.0]: https://github.com/ml-rust/scadar/compare/v0.13.0...v0.14.0
[0.13.0]: https://github.com/ml-rust/scadar/compare/v0.12.0...v0.13.0
[0.12.0]: https://github.com/ml-rust/scadar/compare/v0.11.0...v0.12.0
[0.11.0]: https://github.com/ml-rust/scadar/compare/v0.10.0...v0.11.0
[0.10.0]: https://github.com/ml-rust/scadar/compare/v0.9.0...v0.10.0
[0.9.0]: https://github.com/ml-rust/scadar/compare/v0.8.0...v0.9.0
[0.8.0]: https://github.com/ml-rust/scadar/compare/v0.7.0...v0.8.0
[0.7.0]: https://github.com/ml-rust/scadar/compare/v0.6.1...v0.7.0
[0.6.1]: https://github.com/ml-rust/scadar/compare/v0.6.0...v0.6.1
[0.6.0]: https://github.com/ml-rust/scadar/compare/v0.5.0...v0.6.0
[0.5.0]: https://github.com/ml-rust/scadar/compare/v0.4.0...v0.5.0
[0.4.0]: https://github.com/ml-rust/scadar/compare/v0.3.0...v0.4.0
[0.3.0]: https://github.com/ml-rust/scadar/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/ml-rust/scadar/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/ml-rust/scadar/releases/tag/v0.1.0
