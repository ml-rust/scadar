# Operations Guide

This guide covers installing, configuring, running, and monitoring the `scadar` server binary.

## Install

| Method | Command |
| --- | --- |
| From crates.io | `cargo install scadar --locked` |
| From a release archive | Unpack it, then `cargo build --offline --locked --release`. Copy `target/release/scadar` to `/usr/local/bin/`. |

Rust 1.95 or newer is needed to build. Check the install with `scadar` (no arguments prints usage).

## Commands

| Command | Purpose |
| --- | --- |
| `scadar check-config <path>` | Load and validate a configuration, its tag catalog, and its equipment type packs, and check that every account needing a second factor has one. |
| `scadar config diff --config <current> --new <new> [--json]` | Validate a new configuration and list its changes, each marked safe or sensitive. |
| `scadar print-default-config` | Print an annotated example configuration. |
| `scadar print-default-catalog` | Print the example tag catalog the example configuration refers to. |
| `scadar print-default-equipment` | Print the core equipment type pack the example configuration refers to. |
| `scadar add-user --config <path> --user <name> --role <role>` | Create or replace a login. The password is the first line of stdin. |
| `scadar totp-new --user <name> (--config <path> \| --node <id>) [--out <file>]` | Print a new TOTP secret and its `otpauth://` URI for an authenticator app. See [Two-Step Sign-In](#two-step-sign-in). |
| `scadar run --config <path> [--stop-file <path>] [--stop-on-stdin-eof]` | Run a node until a stop is requested. |
| `scadar pair-certs --out <dir> --nodes <id>,<id>` | Write a private CA and one certificate and key per pair node for `ha.transport: mtls`. See [Active-Standby Pair](#active-standby-pair). |
| `scadar incident-export --config <path> --from <time> --to <time> --out <path> [--actor <name>]` | Write a signed incident bundle from the store of a stopped node. See [Incident Bundle](#incident-bundle). |

Roles: `viewer`, `operator`, `engineer`, `admin`, `auditor`.

Exit codes: `0` on success, `2` on any error or on an unclean shutdown.

## First Configuration

```sh
sudo install -d -m 0750 -o root -g scadar /etc/scadar
scadar print-default-config  | sudo tee /etc/scadar/site.yaml
scadar print-default-catalog | sudo tee /etc/scadar/catalog.yaml
sudo install -d -m 0750 -o root -g scadar /etc/scadar/equipment
scadar print-default-equipment | sudo tee /etc/scadar/equipment/core.yaml
scadar check-config /etc/scadar/site.yaml
```

`check-config` reports every finding with its config path, for example `http.tick_ms`. It prints one `OK:` line with node, driver, equipment instance, alarm, and tag counts when the file is valid. The alarm and tag counts include those of equipment instances.

Path rules:

- `catalog` and `equipment_types` resolve against the directory of the config file.
- Relative `storage` and `auth.store_path` paths also resolve against that directory.
- Use absolute paths for state, such as `/var/lib/scadar/historian.db`, `/var/lib/scadar/critical.spill`, and `/var/lib/scadar/users.json`. The config directory is usually read-only to the service.
- `storage.spill.path` must differ from `storage.db_path`.

Main sections:

| Section | Notes |
| --- | --- |
| `schema_version` | Must be `1`. Unknown keys are refused. |
| `node` | `id` and `site`, both non-empty. |
| `mode` | `full` (default) or `shadow`. Shadow is read-only and cannot pair for HA. |
| `http` | `bind` socket address, `max_clients` above zero, `tick_ms` within 250 to 500. |
| `equipment_types`, `equipment` | Equipment type packs and the equipment declared from them. See [Equipment Templates](#equipment-templates). |
| `alarms` | Per tag: `hi` and/or `lo` (`lo` below `hi`), `deadband` of zero or more, `priority`, optional `flood_group`. |
| `drivers` | Field drivers and their points. |
| `storage` | `db_path`, `spill` (`path`, `max_bytes`, `sync`), `memory_capacity`, `sdt_defaults`. |
| `audit` | `signer.kid`, `signer.seed` (secret source), `epoch` (number or secret source, at least 1, default 1). |
| `ha` | `mode` `standalone` (default) or `pair`. See Active-Standby Pair. |
| `auth` | `store_path`, optional `config` (hashing, idle timeout, break-glass, backoff), optional `users` (per-account `totp`). |
| `sbo` | Select-before-operate timing and second-approver rule. |
| `security` | `mfa_required_roles`, event aggregator, failed-login burst detector, time sync thresholds, watched certificates. |
| `siem` | `sink`. |

`storage.spill.sync` is `every_append` or `every_n(N)` with N of at least 1. With `every_append`, the critical records of each engine step are written to the spill together and synced to disk once, before that step's control writes and operator replies go out. With `every_n(N)`, the sync runs once N records were written since the last one. The sync never holds up the storage thread, so the spill keeps draining on a slow disk.

Fixed limits (not configurable): 64 KiB request body, 8 KiB request head, 5 s socket timeout, 10 s to receive a request, 1024 sessions, 15 s WebSocket ping.

## Equipment Templates

Define a kind of equipment once as a type, then declare each piece of equipment as an instance. At load, every instance expands into catalog tags, alarms, and Modbus points on its driver. The expanded items get every check hand-written ones get, and the running node sees no difference. `examples/server/equipment/core.yaml` holds the types `motor`, `pump`, `valve`, `tank`, and `meter`; `scadar print-default-equipment` prints it.

```yaml
equipment_types: [equipment/core.yaml]
equipment:
  - id: PUMP_01
    type: pump
    driver: plc-1
    tag_base: 1
    params: { coil: 0, input: 0, low_flow: 12.5 }
```

This adds `PUMP_01.RUN` (tag id 1) and `PUMP_01.FLOW` (tag id 2) to the catalog, a low flow alarm on `PUMP_01.FLOW` at 12.5, and their two points to driver `plc-1`.

**Type packs**: each file under `equipment_types` has `schema_version: 1` and a list of `types`. Type ids are unique across all packs. A type has:

| Field | Notes |
| --- | --- |
| `id` | 1 to 64 ASCII letters, digits, `_`, or `-`. |
| `description` | What the type models; not empty. |
| `params` | Map of parameter name to `{ description, default }`, both optional. A parameter without `default` must be set by each instance. Names are ASCII letters, digits, or `_`. |
| `tags` | Catalog tag fields (`data_type`, `unit`, `faceplate`, `max_age_ms`, `write_policy`, `class`, `historian`). `name` is relative, such as `RUN` or `PUMP.SPEED`. `id` is added to the instance's `tag_base`. |
| `alarms` | Alarm fields with a relative `tag`. `hi`, `lo`, and `deadband` may reference parameters; `flood_group` is text or `${name}`. |
| `points` | Modbus point fields with a relative `tag`. `address`, `scale`, and `offset` may reference parameters; `word_order` is `big`, `little`, or `${name}`. |
| `faceplate` | Optional; set on every tag that does not name its own. |

A type may not list two alarms or two points on one tag. A configuration, expanded or not, may not alarm one tag twice. A configuration, catalog, or type pack file larger than 16 MiB is refused before it is read.

**Instances**: `id` is 1 to 64 ASCII letters, digits, `_`, or `-`, unique, and becomes the tag prefix: tag `RUN` of instance `PUMP_01` is `PUMP_01.RUN`. `type` names a type. `tag_base` is the first tag id. `driver` names a Modbus or simulator driver and is required when the type has points. `params` sets parameter values: numbers, or text for text fields.

**Parameters and offsets**: a numeric field is a number, `${name}`, or `${name} + N` with a whole `N` of zero or more. Nothing else is evaluated. An address must come out as a whole number from 0 to 65535. In flow style (`{ ... }`), quote a reference: `address: "${base} + 2"`.

**Mixing with hand-written items**: hand-written catalog tags, alarms, and points keep working beside instances. A tag name or tag id taken twice, an alarm on a tag an instance already alarms, or a point on a tag an instance already polls on the same driver is refused and names both sources.

**Errors** name the place to fix:

- `equipment_types[0]: types[1].alarms[0].hi: unknown param 'hi_lvl'`: a mistake in the type, in the pack listed first, second type.
- `equipment[2].params.base: required by type 'pump'`, `equipment[2].params.bas: unknown param 'bas' for type 'pump'`, `equipment[2].type: unknown type 'pmup'`, `equipment[2].driver: unknown driver 'plc-9'`: a mistake in the third instance.
- `equipment[2].params.base: address 70002 is outside 0..=65535 (used by equipment_types[0]: types[1].points[1].address)`: a parameter value that does not fit the field that uses it.
- `equipment[2].points[1].address: overlaps drivers[0].points[3] in the same area`: a check on an expanded item names the instance and the template entry, here the second point of the type.
- `equipment[2].tag_base: tag id 6 of 'TANK_02.LEVEL' collides with tag id 6 of the catalog`: two sources claim one tag id.

Changing an instance or a type is a change to what it expands to; see [Config Reload](#config-reload).

## Secrets

Secrets are never stored in the config. A secret field holds a source:

| Source | Meaning |
| --- | --- |
| `env:VAR` | Read from environment variable `VAR` (letters, digits, underscore). |
| `file:PATH` | Read from a file. On Unix the mode must be `0600` or `0400`. |

Trailing whitespace is trimmed. An empty value is refused.

The signing seed is 32 bytes as 64 lowercase hex characters:

```sh
head -c 32 /dev/urandom | od -An -vtx1 | tr -d ' \n' | sudo install -m 0600 -o scadar -g scadar /dev/stdin /etc/scadar/seed.hex
```

Then set `audit.signer.seed: file:/etc/scadar/seed.hex`. Keep a copy of the seed in secure offline storage. Chain verification depends on the matching public key.

## OPC UA Client Driver

A `kind: opcua` driver subscribes to nodes on an OPC UA server. It is in builds made with the `opcua` feature:

```sh
cargo install scadar --features opcua
```

A build without the feature refuses `kind: opcua` at startup.

```yaml
drivers:
  - id: plc-2
    kind: opcua
    endpoint: opc.tcp://10.0.0.6:4840
    poll_ms: 250              # how often received changes are applied
    timeout_ms: 5000          # connect and per-request timeout
    watchdog_timeout_ms: 10000
    opcua:
      security_policy: basic256sha256
      security_mode: sign_and_encrypt
      auth: { username: scadar, password: file:/etc/scadar/opcua.pass }
      pki_dir: /var/lib/scadar/opcua-pki
      points:
        - { tag: TANK_01.LEVEL, node: "ns=2;s=Tank1.Level", sampling_ms: 250 }
        - { tag: VALVE_01.COMMAND, node: "ns=2;i=1001", writable: true }
```

| Key | Notes |
| --- | --- |
| `endpoint` | `opc.tcp://host:port[/path]`. The host you give replaces the host the server advertises. |
| `unit_id`, `fence_register`, `points` | Not used. Points go under `opcua.points`. |
| `opcua.security_policy` | `basic256sha256`, `aes256_sha256_rsapss`, or `none`. |
| `opcua.security_mode` | `sign` or `sign_and_encrypt`; `none` only with policy `none`. |
| `opcua.allow_insecure` | Must be `true` to use policy `none`. Default `false`. |
| `opcua.auth` | `anonymous` (default) or `{ username, password }`. `password` is a secret source. A password needs a policy other than `none`. |
| `opcua.pki_dir` | Client certificate store. See trust steps below. |
| `opcua.session_timeout_ms` | Requested session timeout. Default 60000. |
| `opcua.publish_interval_ms` | Subscription publish interval. Default 500. |
| `opcua.unfenced_writes` | Allow writes in an HA pair. Default `false`. See the security note. |
| `opcua.points[].tag` | Catalog tag. Each tag once per driver. |
| `opcua.points[].node` | Node id: `ns=<n>;i=<n>`, `ns=<n>;s=<text>`, `ns=<n>;g=<guid>`, or `ns=<n>;b=<base64>`. |
| `opcua.points[].sampling_ms` | Server sampling interval. Default the publish interval. |
| `opcua.points[].writable` | Allow control writes to the node. Default `false`. |

Values: booleans and integers fill any tag type; `Float` and `Double` fill only float tags. Other node types read as quality `ConfigError`. The sample time is the source timestamp, then the server timestamp, then the receive time.

Quality: Good stays Good, Uncertain stays Uncertain. Bad communication codes (for example `BadNoCommunication`) become `BadCommFailure`; bad node, access, and type codes become `ConfigError`; other Bad codes become `BadSensorFailure`. A lost session marks every point `BadCommFailure` and raises `SCADA_COMM_LOSS`, as for Modbus. The driver reconnects with backoff up to 30 s and restores the subscription.

Writes read the node first to learn its data type, then write the value converted to that type. Out-of-range values are refused.

Trust steps:

1. Start scadar once. On first use with a security policy other than `none`, the driver creates its own certificate and key under `pki_dir/own` and `pki_dir/private`.
2. The first connection fails because the server certificate is not trusted yet. The driver stores that certificate under `pki_dir/rejected`.
3. Check its fingerprint against the server, then move it into `pki_dir/trusted`.
4. Trust the client certificate `pki_dir/own/cert.der` on the server.

Security note: OPC UA has no fence register. In an HA pair a deposed node cannot be fenced at the server, so writable OPC UA points are refused unless `unfenced_writes: true`. Set it only when the server itself guards against writes from two clients, or when a write from a deposed node is harmless.

## OPC UA Server

Other OPC UA clients (UaExpert, Ignition, Kepware) can browse, read, and subscribe to every catalog tag. It is in builds made with the `opcua` feature. A build without the feature refuses `opcua_server.enabled: true` at config check.

```yaml
opcua_server:
  enabled: true
  bind: 0.0.0.0:4840
  pki_dir: /var/lib/scadar/opcua-server-pki
```

| Key | Notes |
| --- | --- |
| `enabled` | Serve OPC UA. Default `false`. |
| `bind` | Listen address. Default `0.0.0.0:4840`. Endpoint URLs carry this host, so bind a routable address when clients use the advertised URL. |
| `endpoint_path` | Endpoint path. Default `/`. |
| `security` | List of `{ policy, mode }`. Default `[{ policy: basic256sha256, mode: sign_and_encrypt }]`. Policies: `basic256sha256`, `aes256_sha256_rsapss`, `none`. Modes: `sign`, `sign_and_encrypt`, and `none` only with policy `none`. |
| `allow_insecure` | Must be `true` to offer policy `none`. Default `false`. |
| `allow_anonymous` | Accept anonymous sessions. Default `false`. |
| `pki_dir` | Server certificate store, relative to the config directory. Default `pki/opcua-server`. |
| `namespace_uri` | Namespace of the tag nodes. Default `urn:scadar:<node.id>`. |
| `max_sessions` | Most concurrent sessions, 1 to 1024. Default 32. |

Address space: the folder `Objects/Tags` holds one variable per catalog tag with node id `ns=<n>;s=<tag name>`, where `<n>` is the index of `namespace_uri`. Float tags are `Double`, int tags `Int64`, bool tags `Boolean`. The source timestamp is the sample time. Until a tag has a value it reads `BadWaitingForInitialData`.

| scadar quality | OPC UA status |
| --- | --- |
| `Good` | `Good` |
| `Uncertain` | `Uncertain` |
| `Substituted` | `GoodLocalOverride` |
| `Stale` | `UncertainLastUsableValue` |
| `BadCommFailure` | `BadCommunicationError` |
| `BadSensorFailure` | `BadSensorFailure` |
| `ConfigError` | `BadConfigurationError` |

The address space is read-only: writes are refused. Control stays in the web API, which runs select-before-operate and the audit log.

Logins: clients log in with a user from the user store (`scadar add-user`). Every role may read. OPC UA has no field for a one-time code, so an account that needs one (see [Two-Step Sign-In](#two-step-sign-in)) is refused even with the right password, and each refusal is a security event. Give OPC UA clients their own `viewer` account without a second factor; the server is read-only. Each login, failed or not, is recorded in the audit chain and sent to the SIEM sink like a web API login, and failed logins count toward the same lockout. On a `none` endpoint the password is still encrypted with the server certificate.

Live changes reach the server through the same feed as WebSocket clients, with a subscriber slot of its own, so WebSocket clients filling `http.max_clients` cannot starve it.

Trust steps:

1. Start scadar once. The server creates its certificate and key under `pki_dir/own` and `pki_dir/private`.
2. Trust `pki_dir/own/cert.der` in the client.
3. The first secure connection from a client fails, and its certificate is stored under `pki_dir/rejected`. Check its fingerprint, then move it into `pki_dir/trusted`.

Metrics: `scadar_opcua_server_up` (1 while the server accepts connections) and `scadar_opcua_server_sessions` (open sessions). `/healthz` detail shows the same under `opcua_server`.

## Sparkplug B

scadar can publish live tag values to an MQTT broker as an Eclipse Sparkplug B edge node, so MES, historians, and Unified Namespace tools (Ignition, HiveMQ, Canary, and others) receive them without polling. It is in builds made with the `sparkplug` feature:

```sh
cargo install scadar --features sparkplug
```

A build without the feature refuses a `sparkplug` section at config check.

```yaml
sparkplug:
  broker: mqtts://broker.plant.example:8883
  group_id: plant1
  edge_node_id: scadar-a
  username: scadar
  password: file:/etc/scadar/mqtt.pass
  tls: { ca: /etc/scadar/mqtt-ca.pem }
  publish_ms: 1000
```

| Key | Notes |
| --- | --- |
| `broker` | `mqtts://host[:port]`, default port 8883. `mqtt://host[:port]` (port 1883) is accepted only for a loopback host such as `127.0.0.1` or `localhost`, since it sends values and the password in clear text. |
| `group_id` | Sparkplug group id. No `+`, `#`, `/`, or control characters. |
| `edge_node_id` | Sparkplug edge node id; unique in the group. Same rules as `group_id`. |
| `client_id` | MQTT client id. Default `scadar-<group_id>-<edge_node_id>`. |
| `username` | MQTT user name. |
| `password` | Secret source (`env:VAR` or `file:PATH`, see [Secrets](#secrets)). Needs `username`. |
| `tls.ca` | PEM CA certificates trusted for the broker. Default the operating system's roots. |
| `tls.cert`, `tls.key` | PEM client certificate and key for brokers that require one. Set both or neither. The key file must be mode 0600 or tighter. |
| `publish_ms` | Shortest time between two data messages, 10 to 3600000. Changes in between are batched, latest value per tag. Default 1000. |
| `tags` | Catalog tag names to publish. Default every catalog tag. |

Topics: `spBv1.0/<group_id>/NBIRTH/<edge_node_id>`, `NDATA`, `NDEATH`, and `NCMD` at the same place. Devices (`DBIRTH`, `DDATA`) are not used: every tag is a node metric.

Birth and death:

- scadar connects with a clean session and sets the MQTT will to an `NDEATH` (QoS 1, not retained) carrying the `bdSeq` metric.
- It subscribes to `NCMD`, then publishes `NBIRTH` with `seq` 0, the same `bdSeq`, the `Node Control/Rebirth` metric, and every published tag with its current value.
- Each `NDATA` carries the changed tags and the next `seq`, 1 to 255 and round to 0.
- Each new connection uses the next `bdSeq` (0 to 255, wrapping) and sends a fresh `NBIRTH`. The MQTT keep alive is 30 s: scadar pings when it has sent or received nothing for 15 s and drops the session when the ping goes unanswered for 30 s. A lost connection is retried after 1 s, doubling up to 30 s.
- On stop, scadar publishes `NDEATH` with the session's `bdSeq` and disconnects. If it cannot, the broker publishes the will instead.

Metrics: in `NBIRTH` each tag has its tag name as metric name and its catalog tag id as alias. `NDATA` sends the alias only. Float tags are `Double`, int tags `Int64`, bool tags `Boolean`. The metric timestamp is the sample time.

Quality: Sparkplug metrics carry no quality. A sample of quality `Good`, `Uncertain`, or `Substituted` is published with its value. `BadCommFailure`, `BadSensorFailure`, `ConfigError`, and `Stale` samples, and tags with no value yet, are published with `is_null: true`, so a consumer never takes a bad reading for a good one.

Commands: an `NCMD` that sets `Node Control/Rebirth` to true makes scadar send a new `NBIRTH`. Tag writes over Sparkplug are not supported: every other command, and any command over 64 KiB, is ignored and counted. Control stays in the web API, which runs select-before-operate and the audit log.

Active-standby pair: only the active leader publishes. A node that loses leadership publishes `NDEATH` and disconnects; the new leader connects with the same `edge_node_id` and publishes `NBIRTH`.

Live changes reach the edge node through the same feed as WebSocket clients, with a subscriber slot of its own, so WebSocket clients filling `http.max_clients` cannot starve it.

Metrics: `scadar_sparkplug_connected`, `scadar_sparkplug_published_total`, `scadar_sparkplug_births_total`, `scadar_sparkplug_commands_ignored_total`, and `scadar_sparkplug_connect_failures_total`. `/healthz` detail shows the same under `sparkplug`, with the current `bd_seq`.

## First User

```sh
printf '%s\n' "$PASSWORD" | scadar add-user --config /etc/scadar/site.yaml --user alice --role admin
```

- The password is the first line of stdin, at most 1024 bytes, not empty.
- Run the command as the service user so the store keeps the right owner.
- A missing store file is created with mode `0600`. An existing file with any group or other access is refused.
- Writes are atomic: a temporary file is synced and renamed over the store.
- Running it again for the same user replaces that user.
- Restart the node to load changes. A running node does not reread the store.
- An `engineer` or `admin` account also needs a TOTP secret before the node starts. See [Two-Step Sign-In](#two-step-sign-in).

## Two-Step Sign-In

Accounts that can change the plant configuration or the users need a one-time code at web login, from an authenticator app: TOTP (RFC 6238) with SHA-1, 30-second steps, and 6 digits.

```yaml
auth:
  store_path: /var/lib/scadar/users.json
  users:
    alice: { totp: file:/etc/scadar/alice.totp }
security:
  mfa_required_roles: [engineer, admin] # the default
```

| Key | Notes |
| --- | --- |
| `security.mfa_required_roles` | Roles whose accounts need a code. Default `[engineer, admin]`. `[]` turns the second factor off. |
| `auth.users.<name>.totp` | Secret source (`env:VAR` or `file:PATH`) holding the account's base32 secret. An account with a secret needs a code whatever its role. |

`operator` is not in the default list because control-room operators often share a console and must act at once during an upset. Add `operator` to require codes of them too.

The node refuses to start, and `check-config` fails, when an enabled account of a listed role has no `totp`. A secret that cannot be read or is shorter than 128 bits also stops the start.

Enrol an account:

```sh
scadar totp-new --user alice --config /etc/scadar/site.yaml --out /etc/scadar/alice.totp
```

1. The command prints the secret and an `otpauth://` URI with issuer `scadar` and account `alice@<node id>`. Enter the secret in the authenticator app, or show the URI as a QR code.
2. With `--out` it also writes the secret to a new file with mode `0600`. It never overwrites a file. Without `--out` it writes nothing.
3. Set `auth.users.alice.totp: file:/etc/scadar/alice.totp`, make the file readable by the service user only, and restart the node.

Login: send the password and the code together, `{"user","password","code"}`. Without `code`, an account that needs one gets 401 with body `{"error":"mfa_required"}` once the password matches; ask for the code and send the login again. A wrong code is a failed login: it is audited, sent to the SIEM sink, and counts toward the same lockout as a wrong password. The code of the current step and of one step either side is accepted. Each step is accepted once per account, so a used code cannot log in again. Codes and secrets are never logged.

Each node checks codes against its own clock, so keep time sync healthy. A restart forgets which steps were used, so a code seen just before a restart can be used once more for up to 90 seconds.

## Directory Sign-In

Operators can sign in with their directory account through an OpenID Connect provider: Keycloak, Microsoft Entra ID, Okta, Authentik, or any provider with discovery. Their groups decide their role. Local accounts keep working beside it. It needs [HTTPS](#https) (`http.tls`): the sign-in request carries the directory password, so `check-config` and start refuse `auth.ldap` without `http.tls`.

```yaml
http:
  bind: 0.0.0.0:8443
  max_clients: 64
  tick_ms: 250
  tls: { cert: tls/web.pem, key: tls/web.key }
auth:
  store_path: /var/lib/scadar/users.json
  oidc:
    issuer: https://idp.example.com/realms/plant
    client_id: scadar
    client_secret: file:/etc/scadar/oidc.secret
    redirect_url: https://scada.example.com:8443/auth/oidc/callback
    role_map:
      plant-viewers: viewer
      plant-operators: operator
      plant-engineers: engineer
    require_mfa_claim: { claim: amr, values: [mfa, otp] }
```

| Key | Notes |
| --- | --- |
| `issuer` | `https://` issuer URL. The node reads `<issuer>/.well-known/openid-configuration`; its `issuer` must match exactly. |
| `client_id`, `client_secret` | Confidential client registered at the provider. The secret is a source: `env:VAR` or `file:PATH` (mode `0600`). |
| `redirect_url` | This node's `https://` URL ending in `/auth/oidc/callback`, exactly as registered at the provider. |
| `scopes` | Default `[openid, profile, email, groups]`. Must hold `openid`. |
| `groups_claim` | ID token claim with the user's groups. Default `groups`. |
| `username_claim` | ID token claim with the username. Default `preferred_username`. |
| `role_map` | Group to role. A user in several mapped groups gets the most privileged role, in this order: `viewer`, `auditor`, `operator`, `engineer`, `admin`. A user in no mapped group cannot sign in. |
| `ca` | Optional PEM file of CA certificates to trust for the provider, such as a private CA. When set, only these are trusted. When unset, the operating system's certificate store is used; if it holds no usable certificate the node refuses to start. |
| `require_mfa_claim` | Optional claim that proves the provider checked a second factor. Default claim `amr`, default values `[mfa, otp]`; any one value is enough. The claim may be a string or a list. |

`http.tls` is required: the node and `check-config` refuse `auth.oidc` without it, because the callback carries an authorization code.

Sign-in flow:

1. The browser opens `GET /auth/oidc/login`. The node redirects it to the provider with the Authorization Code flow, PKCE (S256), a random `state`, and a random `nonce`. The `state` is also set in a short-lived cookie, so the callback must come back to the same browser.
2. After sign-in, the provider redirects to `/auth/oidc/callback`. Each `state` works once and for five minutes at most. At most 256 sign-ins are in progress at once; a new one past that drops the oldest. One client address may have at most 8 in progress: the next one answers 429 and raises a rate-limited `AUTH` failure event.
3. The node trades the code for an ID token at the token endpoint (`client_secret_basic` or `client_secret_post`, as discovery offers). It checks the signature (RS256 or ES256, keys from the provider's JWKS), `iss`, `aud`, `azp`, `exp`, `iat`, `nbf` with 60 seconds of clock skew, and the `nonce`.
4. The node opens a normal session with the mapped role and seals a login audit record for actor `oidc:<username>` with the issuer. The browser lands on `/`. The username must be 1 to 64 bytes without control characters, invisible format characters (such as zero-width spaces or bidirectional marks), or leading or trailing whitespace. Local usernames may not start with `oidc:`; `check-config` and `add-user` refuse them.

Any failure shows a plain "Sign-in failed" page. The reason goes only to the audit chain and the SIEM sink as an `AUTH` failure event, such as `id token claim: aud`, `no mapped group`, or a reused `state`. Codes, tokens, and secrets are never logged.

Second factor: roles in `security.mfa_required_roles` (by default `engineer` and `admin`) sign in through the provider only when `require_mfa_claim` is set and the ID token carries one of its values. Configure the provider to require a second factor for those users. Without `require_mfa_claim` those roles are refused directory sign-in with a security event; they can still use a local account with a TOTP code.

Provider outages:

- Start does not contact the provider. A background probe fetches discovery right after start and then once a minute. Health shows `auth.oidc`: `unknown` before the first probe completes, then `ok` or `unreachable`. Without `auth.oidc` the field is `null`.
- `unreachable` covers any failed discovery, JWKS, or probe fetch: no answer, TLS or framing errors, any non-200 status, a malformed document, an issuer mismatch, or a non-`https` endpoint. A misconfigured provider is treated as down.
- Discovery and keys are cached. After a failure they are fetched again at most once a minute, and an unknown key id fetches the JWKS again at most once a minute.
- Each provider request has a 5-second connect limit, a 10-second total limit, and a 1 MiB response limit. Redirects are not followed. TLS 1.2 and 1.3 are accepted.
- While the provider is `unreachable` or still `unknown`, local accounts still sign in and `GET /auth/oidc/login` answers 503 when discovery cannot be fetched. Every local sign-in in either state seals and sends one `AUTH` warning, `local sign-in fallback used by <user>`, which is never rate-limited. Keep at least one local admin account for that case.

Keycloak example client:

1. In the realm, create a client: Client type `OpenID Connect`, Client ID `scadar`, Client authentication on, Standard flow on, Direct access grants off.
2. Set Valid redirect URIs to the node's callback, for example `https://scada.example.com:8443/auth/oidc/callback`. In Advanced, set Proof Key for Code Exchange method to `S256`.
3. Copy the secret from the Credentials tab into `/etc/scadar/oidc.secret`, mode `0600`, owned by the service user.
4. In Client scopes, add a mapper of type Group Membership with token claim name `groups` to the ID token. Turn Full group path off, or write `role_map` keys with the leading `/`, such as `/plant-operators`.
5. To prove a second factor, require OTP in the browser flow for engineers and admins, and add the Authentication Method Reference (AMR) mapper to the client's dedicated scope so the ID token carries `amr`. Match the values in `require_mfa_claim`.
6. Set `issuer` to `https://<keycloak host>/realms/<realm>`.

Entra ID uses `https://login.microsoftonline.com/<tenant>/v2.0` as issuer and sends group object ids in `groups` unless the app is set to emit names. Map those ids in `role_map`.

## LDAP and Active Directory Sign-In

Operators can sign in with their directory password through the normal sign-in form and `POST /api/login`. The node checks the password against an LDAP directory, such as Active Directory or OpenLDAP. Their groups decide their role. Local accounts keep working beside it. It needs [HTTPS](#https) (`http.tls`): the sign-in request carries the directory password, so `check-config` and start refuse `auth.ldap` without `http.tls`.

Active Directory:

```yaml
auth:
  store_path: /var/lib/scadar/users.json
  ldap:
    url: ldaps://dc1.corp.example.com # port 636 by default
    ca: /etc/scadar/corp-ca.pem
    bind_dn: CN=svc-scadar,OU=Service Accounts,DC=corp,DC=example,DC=com
    bind_password: file:/etc/scadar/ldap.secret
    user_base: OU=Staff,DC=corp,DC=example,DC=com
    # user_filter: (&(objectClass=user)(sAMAccountName={username})) # the default
    # username_attribute: sAMAccountName # the default
    role_map:
      CN=Plant-Operators,OU=Groups,DC=corp,DC=example,DC=com: operator
      CN=Plant-Engineers,OU=Groups,DC=corp,DC=example,DC=com: engineer
```

OpenLDAP with StartTLS:

```yaml
auth:
  ldap:
    url: ldap://ldap.example.com # port 389 by default
    starttls: true
    bind_dn: cn=scadar,ou=services,dc=example,dc=com
    bind_password: env:SCADAR_LDAP_PASSWORD
    user_base: ou=people,dc=example,dc=com
    user_filter: (uid={username})
    username_attribute: uid
    role_map:
      cn=plant-operators,ou=groups,dc=example,dc=com: operator
```

OpenLDAP needs the `memberOf` overlay, or set `group_attribute` to an attribute of the user entry that lists the user's group DNs.

| Key | Notes |
| --- | --- |
| `url` | `ldaps://host[:port]`, or `ldap://host[:port]` with `starttls: true`. Plain unencrypted LDAP is refused. |
| `starttls` | Upgrade an `ldap://` connection with StartTLS before any bind. Default `false`. Not allowed with `ldaps://`. |
| `ca` | Optional PEM file of CA certificates to trust for the directory. When unset, the operating system's certificate store is used; if it holds no usable certificate the node refuses to start. |
| `bind_dn`, `bind_password` | Service account that searches for users. The password is a source: `env:VAR` or `file:PATH` (mode `0600`). Give it read access to the user base only. |
| `user_base` | Search base of users. The search covers the whole subtree below it. |
| `user_filter` | Filter finding one user. `{username}` is replaced by the login name, escaped as RFC 4515 requires, so a name such as `*)(uid=*` matches only itself. Default `(&(objectClass=user)(sAMAccountName={username}))`. Supported: `&`, `|`, `!`, `=`, `=*`, `>=`, `<=`, `~=`. Substring and extensible matches are refused. |
| `username_attribute` | Attribute of the matched entry holding the user's canonical name, which names the actor whatever was typed, such as a `mail` alias. Default `sAMAccountName`; OpenLDAP usually needs `uid`. The entry must hold exactly one value of printable ASCII without spaces, else the sign-in is refused: a directory with non-ASCII account names needs an ASCII attribute here. |
| `group_attribute` | User attribute listing group DNs. Default `memberOf`. |
| `group_match` | How `role_map` keys name groups. `dn` (default): a key is the group's full DN, compared ignoring ASCII case and spaces around commas; `check-config` refuses a key without `=`. `cn`: a key may also be the value of the group's leading `CN`, ignoring case. With `cn`, anyone allowed to create a group anywhere in the directory can claim a mapped role by naming a group after it: use it only when group creation is not delegated. |
| `role_map` | Group to role, as set by `group_match`. A user in several mapped groups gets the most privileged role. A user in no mapped group cannot sign in. |
| `timeout_ms` | Limit of one exchange with the directory, connect included. Default `5000`, range `100..=60000`. |

Sign-in:

1. A login name that is a local account, enabled or not, always signs in locally. Any other name goes to the directory.
2. The node binds as the service account, searches `user_base` with `user_filter` and a size limit of 2, and needs exactly one entry. No entry, or more than one, refuses the sign-in. The entry's `username_attribute` gives the canonical name.
3. The node binds as that entry's DN with the given password. An empty password is refused before the directory is contacted, because LDAP treats it as an anonymous bind that succeeds.
4. The node opens a normal session with the mapped role and seals a login audit record for actor `ldap:<canonical name>`, ASCII lowercase, with the directory URL. A user signing in as `Alice@corp.example` through a `mail` alias is `ldap:alice`.

Messages are capped at 1 MiB, response message ids are checked, and referrals are never followed. TLS 1.2 and 1.3 are accepted and the certificate must name the host in `url`.

A refused sign-in answers 401 like a wrong local password. The reason goes only to the audit chain and the SIEM sink as an `AUTH` failure event, such as `no directory entry matched`, `directory refused the password`, or `no mapped group`. Passwords are never logged. A wrong password, an unknown name, or an ambiguous match counts toward the same lockout and backoff as local accounts (`auth.config.remote_*`). It is kept per typed name and per canonical actor: an attempt is charged to the typed name before the directory is contacted and to the canonical actor before the user's bind, so guesses through any alias lock the one account, and parallel attempts cannot run past the grace attempts. A locked-out name or account is refused before the password is sent to the directory, so password guessing is throttled on the node as well as by the directory. Charges of attempts that turn out not to be guesses, such as an unreachable directory, are released. The lockout is kept in memory and a restart clears it.

Local usernames may not start with `ldap:` or `oidc:`; `check-config` and `add-user` refuse them.

Second factor: LDAP has no way to prove a second factor, so the node uses its own TOTP codes. A directory user can be enrolled under `auth.users."ldap:<canonical name>"`, in ASCII lowercase:

```yaml
auth:
  users:
    "ldap:alice": { totp: file:/etc/scadar/ldap-alice.totp }
```

A directory user whose mapped role is in `security.mfa_required_roles` signs in only with such a secret and a valid code; without a secret the sign-in is refused with a security event. A directory user with a secret always needs the code, whatever the role. Codes work as in [Two-Step Sign-In](#two-step-sign-in). Enrol with `scadar totp-new --user ldap:alice ...`.

Directory outages:

- Start does not contact the directory. A background probe binds as the service account right after start and then once a minute. Health shows `auth.ldap`: `unknown` before the first probe completes, then `ok` or `unreachable`. Without `auth.ldap` the field is `null`.
- `unreachable` covers a failed connect, TLS handshake, StartTLS, or service bind, a malformed reply, and a failed search.
- While the directory is `unreachable`, a directory sign-in answers 503. Local accounts still sign in. Every local sign-in while the directory is `unreachable` or still `unknown` seals and sends one `AUTH` warning, `local sign-in fallback used by <user>`, naming the directory URL, which is never rate-limited. Keep at least one local admin account for that case.

## Run and Stop

```sh
scadar run --config /etc/scadar/site.yaml
```

The node prints the HTTP address and the next audit sequence at start.

Stop triggers:

| Trigger | Notes |
| --- | --- |
| `SIGINT`, `SIGTERM`, `SIGHUP` | Request an orderly stop. |
| `--stop-file <path>` | The node stops when the file appears and removes it. The run is refused if the file already exists. Polled every 500 ms. |
| `--stop-on-stdin-eof` | The node stops when stdin closes. |

Relative storage paths resolve against the config directory.

### What Happens on Stop

Each phase waits at most 10 s. The storage phase waits 2 s more.

1. The HTTP server stops accepting. WebSocket sessions close with code 1001.
2. Drivers stop.
3. The engine runs one last step and seals a `server.stop` audit record. Writes still queued are not sent. They are listed in that record.
4. Storage drains its queue and flushes compression tails. Critical records it cannot deliver in time move into the spill file, ahead of records already there.

At the next start, spilled records are delivered first and in order. Nothing is rewritten or dropped.

The node prints a JSON report and exits `0` only when the stop was clean. It exits `2` when a thread missed its deadline, a critical record is held only in memory (`undelivered_memory` above zero), or storage reported an error.

## Health Endpoints

Both return JSON with `live`, `ready`, and `detail`. They need no login.

| Path | 200 when | 503 when |
| --- | --- | --- |
| `GET /healthz` | The engine thread is alive. | It is not. |
| `GET /readyz` | The engine and storage threads are alive, at least one engine step has run, and the last store delivery succeeded. | Any of those is false. |

`detail` carries driver state, storage and spill state, audit sequence, SIEM counters, active system conditions, an `http` object: `tls`, `tls_not_after_ms`, `tls_expiring`, and `cleartext_remote` (see [HTTPS](#https)), and an `auth` object whose `oidc` and `ldap` are each `null`, `unknown`, `ok`, or `unreachable` (see [Directory Sign-In](#directory-sign-in) and [LDAP and Active Directory Sign-In](#ldap-and-active-directory-sign-in)).

## Metrics

`GET /metrics` serves Prometheus text format 0.0.4. It needs no login. Bind the listener to a trusted network.

| Metric | Type | Meaning |
| --- | --- | --- |
| `scadar_up` | gauge | Always 1 while the node serves. |
| `scadar_ready` | gauge | 1 when the node is ready. |
| `scadar_engine_steps_total` | counter | Engine steps run. |
| `scadar_engine_faults_total` | counter | Engine errors not tied to an operator request. |
| `scadar_audit_next_sequence` | gauge | Sequence the next sealed audit record gets. |
| `scadar_queue_critical` | gauge | Critical items held in memory. |
| `scadar_queue_telemetry` | gauge | Telemetry tags pending storage. |
| `scadar_spill_items` | gauge | Critical items in the spill file. |
| `scadar_spill_bytes` | gauge | Spill file length in bytes. |
| `scadar_storage_degraded` | gauge | 1 while the storage-degraded condition is active. |
| `scadar_storage_failures_total` | counter | Failed store deliveries. |
| `scadar_writes_dispatched_total` | counter | Driver writes handed to a driver. |
| `scadar_writes_refused_total` | counter | Driver writes refused by a full or stopped driver queue. |
| `scadar_driver_comm_state{driver}` | gauge | 0 unknown, 1 up, 2 down. |
| `scadar_driver_watchdog_expired{driver}` | gauge | 1 when a driver had no good poll within its watchdog timeout. |
| `scadar_ha_leader` | gauge | 1 while this node is the active leader. |
| `scadar_ha_term` | gauge | Leadership term of this node. |
| `scadar_ha_peer_up` | gauge | 1 while the last peer lease poll was verified. 0 otherwise or when standalone. |
| `scadar_ha_replication_lag_ms` | gauge | Delay of the last alarm state change received from the leader, in ms. 0 when none was received. |
| `scadar_opcua_server_up` | gauge | 1 while the OPC UA server accepts connections. |
| `scadar_opcua_server_sessions` | gauge | Open OPC UA sessions. |
| `scadar_sparkplug_connected` | gauge | 1 while the Sparkplug session to the MQTT broker is up. |
| `scadar_sparkplug_published_total` | counter | Sparkplug messages published: births, data, and deaths. |
| `scadar_sparkplug_births_total` | counter | Sparkplug birth certificates published, rebirths included. |
| `scadar_sparkplug_commands_ignored_total` | counter | Sparkplug node commands ignored (anything but a rebirth request). |
| `scadar_sparkplug_connect_failures_total` | counter | Failed broker connection attempts and lost sessions. |
| `scadar_config_info{sha,catalog_sha,equipment_sha}` | gauge | Always 1; labels carry the SHA-256 of the running configuration and catalog, and the digest of its type packs (empty without type packs). |
| `scadar_config_reloads_total` | counter | Reloads and rollbacks applied since start. |
| `scadar_config_last_reload_timestamp_ms` | gauge | Time of the last applied reload, Unix ms. 0 before the first. |
| `scadar_sessions_active` | gauge | Sessions held. |
| `scadar_ws_subscribers` | gauge | WebSocket subscribers. |
| `scadar_ws_dropped_total` | counter | Subscribers dropped for falling behind. |
| `scadar_auth_events_dropped_total` | counter | Failed-login audit events dropped during a login flood. |

Useful alerts: `scadar_ready == 0`, `scadar_ha_peer_up == 0` in a pair, no node with `scadar_ha_leader == 1`, `scadar_storage_degraded == 1`, `scadar_spill_items > 0` for a long time, `scadar_driver_comm_state == 2`.

## Active-Standby Pair

Two nodes can run as a pair. One leads and writes to the PLCs. The other stands by. Each node polls its peer's lease every `poll_ms`. The pair link has two transports:

- `mtls` (recommended): a dedicated pair port with TLS 1.3 and a certificate on each side. Each node checks that the peer's certificate comes from the pair CA and names the peer. The lease is not served on the web API.
- `hmac` (the default, kept for existing configurations): the lease is fetched over plain HTTP from `GET /api/ha/lease` on the peer's web API and signed with a shared secret.

Set on both nodes (`ha` section):

| Key | Meaning |
| --- | --- |
| `mode` | `pair`. Not allowed with `mode: shadow`. |
| `transport` | `mtls` or `hmac`. Default `hmac`. |
| `peer_id` | The peer's `node.id`. Must differ from this node's `node.id`. |
| `poll_ms` | Peer poll period. Default 1000. |
| `priority` | Election rank when both nodes are standby. The higher value leads. A tie goes to the lower node id. Give the two nodes different values. |
| `config.lease_duration_ms` | Default 10000. Must be at least 3 times `poll_ms`. |
| `config.clock_skew_margin_ms` | Default 1500. Also the largest accepted clock difference to the peer. |
| `config.node_id` | If set, must equal `node.id`. |
| `config.require_witness` | Must be `false`. No witness is polled. |

With `transport: mtls`:

| Key | Meaning |
| --- | --- |
| `pair_bind` | `HOST:PORT` this node listens on for its peer, such as `0.0.0.0:7400`. |
| `peer_addr` | The peer's `pair_bind` address, `HOST:PORT`. |
| `peer_allow_ips` | Optional list of source IPs allowed to connect to `pair_bind`. Default: the addresses `peer_addr` resolves to, re-resolved at most once a minute after a miss. Set it when the peer connects through NAT. Other sources are dropped before any TLS work and counted in `scadar_ha_pair_rejected_total`. |
| `tls.cert` | This node's certificate chain (PEM, leaf first). |
| `tls.key` | This node's private key (PEM). Mode `0600` or tighter. |
| `tls.peer_ca` | CA certificates (PEM) that sign the peer's certificate. |
| `peer_name` | DNS name the peer's certificate must carry. Default `peer_id`. |

Relative `tls` paths resolve against the config directory.

With `transport: hmac`:

| Key | Meaning |
| --- | --- |
| `peer_url` | Peer base URL, `http://HOST:PORT`. Use the peer's `http.bind` address. |
| `peer_secret` | Shared secret as `env:VAR` or `file:PATH`. At least 16 bytes. The same value on both nodes. |

### Pair Certificates

`scadar pair-certs` makes a small private CA for one pair. You can use your own PKI instead: any CA works if each node certificate has the node id (or `peer_name`) as a DNS subject alternative name and allows TLS client and server use.

1. On a trusted machine, run `scadar pair-certs --out pki --nodes node-a,node-b`. It writes `ca.pem`, `ca.key`, and `<node>.pem` / `<node>.key` per node. Keys are ECDSA P-256 with mode `0600`. Existing files are never overwritten.
2. Copy `ca.pem`, `node-a.pem`, and `node-a.key` to node A. Do the same for node B. Keep `ca.key` offline. It signs new node certificates.
3. On node A set:

   ```yaml
   ha:
     mode: pair
     transport: mtls
     pair_bind: 0.0.0.0:7400
     peer_addr: node-b:7400
     peer_id: node-b
     tls: { cert: pki/node-a.pem, key: pki/node-a.key, peer_ca: pki/ca.pem }
     priority: 10
   ```

4. Allow the pair port through the firewall between the two nodes only.
5. CA certificates are valid for 10 years and node certificates for 5 years. Renew node certificates before they expire.

To move an `hmac` pair to `mtls`, stop both nodes, change both configurations, and start them again. A node on `mtls` cannot reach a peer on `hmac`.

Rules:

- With `hmac`, use the same pair secret on both nodes. Keep the file mode `0600`.
- Set `fence_register` on every driver. The PLC register is what stops a stale leader. A driver without it has no such protection.
- Keep node clocks in sync (NTP). Peer replies off by more than the skew margin are rejected.
- Each node keeps its own database, spill file, user store, and audit chain. Create the same users on both nodes.

Behaviour:

- A starting node waits one lease plus the skew margin for a peer answer before it may promote. A running leader is heard first.
- The standby polls, refuses operator writes with 409, and reports ready.
- When the leader stops or becomes unreachable, the standby promotes after the leader's lease runs out. Expect failover in about one lease plus one poll (about 11 s with defaults).
- A node at a lower term that sees a higher term fences itself. It returns to standby after one lease plus the skew margin.
- With `mtls`, the leader sends its operator alarm state to the standby: for each alarm, whether it is acknowledged (with who and when), its shelve (until, who, reason), and its out-of-service window (who, reason). The standby asks for the whole state when the link comes up, then gets each change as it happens. It applies the state over the conditions it measures itself, so after a failover acknowledged alarms stay acknowledged and shelved alarms stay shelved. If the standby falls behind, the leader sends the whole state again and `resyncs` grows.
- Replication needs `transport: mtls` on both nodes. With `hmac`, or a peer on an older release, nothing is replicated and alarm state is per node.
- The standby does not add audit records for replicated changes; the leader already sealed them. A node that takes the lead seals one `ha.state_adopted` record with the replication sequence it holds.
- Process values are not replicated; each node polls its own drivers. Operator sessions and select-before-operate selections are per node: a failover cancels pending selections, so operators log in to the new leader and select again.
- With `mtls`, each node keeps one connection open to its peer and reconnects with backoff (at most 5 s) after a failure.
- A refused peer (certificate from another CA, wrong name, refused client certificate, or a bad lease MAC with `hmac`) raises an `AUTH` security event from actor `ha-peer`, at most one every 10 s.

Check the role:

- `GET /healthz` detail has an `ha` object with `role`, `term`, `lease_expires_at_ms`, a `peer` object (`state`, `link`, `role`, `term`, `polls`, `rejected`, `last_error`), and a `replication` object (`seq`, `lag_ms`, `resyncs`). `link` is `up`, `down`, or `auth_failed`. In sync, the standby's `seq` equals the leader's.
- Metrics: `scadar_ha_leader`, `scadar_ha_term`, `scadar_ha_peer_up`, `scadar_ha_peer_auth_failed`, `scadar_ha_replication_lag_ms`.

## HTTPS

Set `http.tls` to serve the web API, the WebSocket feed, and the operator screens over TLS 1.3. Logins, session cookies, and API tokens then never cross the network in clear text.

```yaml
http:
  bind: 0.0.0.0:8443
  max_clients: 64
  tick_ms: 250
  tls: { cert: tls/web.pem, key: tls/web.key }
```

- `cert` is the PEM chain, leaf first. `key` is the PEM private key of the leaf, mode `0600`. A key file with group or other access is refused.
- Relative paths resolve against the config directory.
- With `http.tls` set, the port speaks HTTPS only. A clear-text request on it is closed at once. There is no redirect port.
- Only TLS 1.3 is offered, with ALPN `http/1.1`. Client certificates are not requested.
- Responses carry `Strict-Transport-Security: max-age=31536000`, and the session cookie is marked `Secure`.
- The TLS handshake counts against the request deadline, so a client that stalls the handshake is cut off like a slow request.
- `ha.transport: hmac` polls the peer's web API in clear text and is refused with `http.tls`. Use `ha.transport: mtls` for the pair.

Use a certificate from your organisation's CA, issued for the name operators type in the browser, and install that CA on the operator stations. `scadar pair-certs` makes certificates for the pair link only: browsers do not trust its private CA.

Without `http.tls`, a node bound to a non-loopback address logs a warning at start, `scadar check-config` prints the same warning, and health shows `http.cleartext_remote: true`. The node still starts.

Certificate expiry:

- At start and once a day the node checks the leaf certificate. Health shows `http.tls_not_after_ms` and `http.tls_expiring`, which is true within 30 days of expiry.
- When the certificate enters the 90, 60, or 30 day window, or expires, the node seals a `security.cert_expiry` audit record and sends a `CERT_EXPIRY` SIEM event with certificate id `http.tls`. Within 30 days it also logs a warning every day.
- Certificates are read at start only. To renew, replace the files and restart the node.

## Web API

All `/api/` responses carry no-store caching headers. POST bodies must be `application/json`.

A session token comes from `POST /api/login`. Send it as `Authorization: Bearer <token>` or as the `scadar_session` cookie.

| Method | Path | Auth | Purpose |
| --- | --- | --- | --- |
| GET | `/healthz` | none | Liveness. |
| GET | `/readyz` | none | Readiness. |
| GET | `/metrics` | none | Prometheus metrics. |
| GET | `/api/ha/lease?nonce=<hex>` | none, signed with the pair secret | Peer lease for an HA pair. Nonce is 32 to 64 lowercase hex characters. The reply carries an `X-Scadar-Ha-Mac` header. Answers 404 on a node that is not in a pair or uses `ha.transport: mtls`. |
| POST | `/api/login` | none | Body `{"user","password"}`, plus `"code"` for an account with a second factor. Returns `{"token"}` and sets the session cookie. User is 1 to 64 bytes, no control characters. See [Two-Step Sign-In](#two-step-sign-in). |
| GET | `/` and `/ui/<file>` | none | Operator screens. See [Operator Screens](#operator-screens). |
| GET | `/api/auth/methods` | none | Sign-in methods as `{"password":true,"oidc":bool}`. |
| GET | `/api/session` | session | Signed-in `user`, `role`, `node`, and whether the role may acknowledge (`can_ack`) or shelve (`can_shelve`). |
| POST | `/api/logout` | session | Ends the session and clears the cookie. Body `{}`. |
| GET | `/api/alarms` | session with telemetry view | Alarms needing attention as `{"alarms":[...],"rev":N}`: `tag`, `priority`, `state`, `since_ms`, `message`, and for a shelved or out-of-service alarm `bypass_until_ms`, `bypass_by`, `bypass_reason`. `rev` grows by one with each change to the list. |
| GET | `/api/tags` | session with telemetry view | Catalog tags as `{"tags":[...]}`: `id`, `name`, `data_type`, and `unit` when the catalog sets one. |
| GET | `/api/mimics` | session with telemetry view | Process graphics as `{"mimics":[...]}`: `id` and `title`, in `hmi.mimics` order. |
| GET | `/api/mimics/<id>` | session with telemetry view | Sanitised SVG of one process graphic, `image/svg+xml`, with `Content-Security-Policy: default-src 'none'; style-src 'self'`. Unknown id answers 404. See [Graphics](#graphics). |
| GET | `/api/cvt` | session with telemetry view | Current value of every tag as `{"samples":[...]}`. |
| POST | `/api/control` | session; role checked per action | Operator action. |
| GET | `/api/audit` | session with audit export | NDJSON audit records. Query `from` (sequence, default 0) and `limit` (1 to 10000, default 1000). Each export is itself audited. |
| GET | `/api/history/raw` | session with telemetry view | Stored samples of one tag. See History Queries. |
| GET | `/api/history/agg` | session with telemetry view | Interval aggregates of one tag. See History Queries. |
| POST | `/api/incident/export` | session with audit export | Signed incident bundle. Body `{"from","to"}`, each Unix milliseconds or an RFC 3339 string. See [Incident Bundle](#incident-bundle). |
| GET | `/ws` | session (header, cookie, or `token` query) | WebSocket live feed. Add `alarms=1` to the query for alarm change notices. |
| POST | `/api/config/stage` | session with config edit | Body is the new configuration YAML (`application/yaml`). See Config Reload. |
| POST | `/api/config/approve/<id>` | session with config edit | Second-engineer approval of a staged configuration. |
| POST | `/api/config/apply/<id>` | session with config edit | Make a staged configuration live. |
| POST | `/api/config/rollback` | session with config edit | Make the previous configuration live again. |

`POST /api/control` body fields:

| Field | Notes |
| --- | --- |
| `action` | `select`, `approve`, `operate`, `cancel`, `ack`, `shelve`, `unshelve`. |
| `tag` | Catalog tag name, 1 to 128 bytes. |
| `command_id` | Optional, 1 to 128 bytes. |
| `value` | Optional number or bool. |
| `reason` | Optional, 1 to 256 bytes. |
| `duration_ms` | Optional integer. |

A success returns `{"correlation_id","verb","tag"}`.

Status codes:

| Code | Meaning |
| --- | --- |
| 200 | Success. |
| 400 | Malformed request, unknown tag, or tag not writable. |
| 401 | No session, expired session, or wrong login. Locked-out accounts and wrong one-time codes also get 401. Body `{"error":"mfa_required"}` asks for the one-time code. |
| 403 | Role lacks the permission, or cross-origin WebSocket. |
| 404 / 405 | Unknown path / wrong method. |
| 408 | Request not received within 10 s. |
| 409 | The engine refused the request in its current state. |
| 413 / 431 | Body above 64 KiB / head above 8 KiB. |
| 415 | POST body is not `application/json` (`application/yaml` for `/api/config/stage`). |
| 429 | Too many attempts. |
| 503 | Too many clients, session limit, engine busy or stopped, or engine reply timed out. |

A 503 for a reply timeout means the outcome is unknown. Check the audit log before retrying.

The session cookie is `scadar_session`, with `Path=/`, `HttpOnly`, and `SameSite=Strict`. With `http.tls` set it also carries `Secure`; without it the cookie has no `Secure` flag, because the connection is clear text.

The API has no CSRF token: `SameSite=Strict` keeps the cookie off cross-site requests, and every POST must carry a JSON body, which a cross-site form cannot send.

Sessions end after 12 hours. After the idle timeout (default 15 minutes) a session is downgraded to viewer role.

## Operator Screens

Open `http://<node>:<port>/` (or `https://` with `http.tls` set) in a browser. The node serves the screens itself: no install, no internet access, no external fonts or scripts.

- **Sign-in**: username and password. An account with a second factor is then asked for its six-digit code. With `auth.oidc` set, a "Sign in with directory" link appears.
- **Alarms**: every alarm that is active, unacknowledged, shelved, out of service, or has bad quality. The list refreshes as soon as an alarm changes, and every 15 seconds as a fallback. Unacknowledged and higher-priority alarms come first. State is written out in words as well as shown in colour.
- **Values**: every catalog tag with its value and unit, quality, and last change time, updated live. Type in the filter box to match tag names or units. Large catalogs show 500 rows per page. Quality other than good is written out, and bad or stale rows are also marked. For a value from the live feed, the last change time is when the browser received the change.
- **Graphics**: the process graphics of `hmi.mimics`, bound to live values. Elements with a faceplate open a small panel on click or Enter: tag, value and unit, quality, last change, and the alarm needing attention, with Acknowledge when the role allows. See [Graphics](#graphics).
- **Actions**: Acknowledge needs a role with `ack_alarm`; Shelve and Unshelve need `manage_bypass`. Buttons appear only for roles that hold the permission. Shelve asks for a duration and a reason. Each action is audited like the same call to `POST /api/control`.
- **Header**: node id, user and role, live feed state, and Sign out. `Live` means the screens get changes as they happen. `Reconnecting` means the feed is lost: the screens retry after 1 second, then wait twice as long each time, up to 30 seconds.

The screens work with a keyboard alone and fit a 1280×800 control-room display or a tablet. They send a strict Content-Security-Policy, so a browser runs no inline script or style. A session idle past the idle timeout drops to viewer, and the node then refuses its actions with a message on screen.

## Graphics

A process graphic (mimic) is an SVG file listed under `hmi.mimics`. Paths resolve against the configuration file's directory; a configuration staged over the API must keep them inside it.

```yaml
hmi:
  mimics:
    - { id: tank-01, title: Tank 01 transfer, file: plant.svg }
```

`id` is 1 to 64 ASCII letters, digits, `-`, or `_`, unique per node. `title` is shown in the Graphics tab. The node reads each file at start, sanitises it, and checks its bindings against the tag catalog. `scadar check-config` runs the same checks. An unknown tag, a bind mode not listed below, a `data-faceplate` that differs from the tag's catalog `faceplate`, or refused content stops the node from starting. Changing `hmi` or an SVG file needs a node restart. `examples/server/plant.svg` is a working example.

**Allowed elements**: `svg`, `g`, `path`, `rect`, `circle`, `ellipse`, `line`, `polyline`, `polygon`, `text`, `tspan`, `title`, `desc`, `defs`, `use`, `symbol`, `linearGradient`, `radialGradient`, `stop`, `clipPath`, `mask`, `marker`, `image`. Any other element is dropped with everything inside it, for example `<style>`, `<a>`, `<metadata>`, and editor-specific elements.

**Allowed attributes**: geometry (`x`, `y`, `width`, `height`, `d`, `points`, `cx`, `r`, `viewBox`, and the like), presentation attributes (`fill`, `stroke`, `stroke-width`, `opacity`, `font-size`, `text-anchor`, and the like), `id`, `class`, `transform`, `data-tag`, `data-bind`, `data-faceplate`, and numeric `data-min` and `data-max`. Other attributes are dropped.

**Styles**: the screens forbid inline styles. A `style` attribute is converted into the presentation attributes it sets, and other declarations are dropped. Style a graphic with presentation attributes. The screens' stylesheet supplies the classes `mimic-state-0` to `mimic-state-3` (white, dark grey, yellow, red fill).

**Refused**: a document holding any of these stops the node from starting.

- `<!DOCTYPE>`, entity declarations, or named entities other than `&lt;`, `&gt;`, `&amp;`, `&quot;`, and `&apos;`
- `<script>`, `<foreignObject>`, `<iframe>`, `<embed>`, `<object>`
- event-handler attributes (`onload`, `onclick`, and every other `on*`)
- `javascript:` or `vbscript:` in any value
- `href` or `xlink:href` that is not a `#fragment` in the same file; an `<image>` may also embed a base64 PNG, JPEG, GIF, or WebP `data:image` URI
- `url(...)` that is not `url(#id)`

The file must be at most 2 MiB, nest at most 64 elements deep, and hold at most 50,000 elements. The browser checks the served SVG again before showing it and inserts it as parsed SVG nodes, never as HTML.

**Bindings**: put `data-tag="<catalog tag name>"` on an element and pick a `data-bind` mode:

| Mode | Effect |
| --- | --- |
| `text` | Element text is the value with its unit. |
| `fill` | Fill is dark grey while the value is non-zero (running, open, on), white while zero. |
| `stroke` | Stroke, the same way. |
| `visibility` | Shown while the value is non-zero, hidden while zero. |
| `rotate` | Turned by the value in degrees about the element's centre. |
| `bar-height` | Height scaled to the value between `data-min` and `data-max` (default 0 to 100), rising from the bottom edge drawn in the file. |
| `bar-width` | Width scaled the same way, growing from the left edge. |
| `state-class` | Class `mimic-state-N`, N the rounded value from 0 to 15. |

Every bound element is also marked by quality: bad or stale quality hatches it grey with a dashed outline (struck-through text), and uncertain or substituted quality dashes it (italic text). `data-tag` without `data-bind` only marks quality.

**Faceplates**: add `data-faceplate="<name>"` to a bound element to make it open the faceplate panel. When the catalog sets `faceplate` on the tag, the name must match it.

## History Queries

History reads use their own read-only database connection, so a long query never delays polling, control, or storage. A query that runs past the engine reply wait (at least 5 s) answers 503. Times are Unix milliseconds; every window is `[start, end)`.

Raw samples: `GET /api/history/raw?tag=LEVEL&start=<ms>&end=<ms>&limit=<n>`. `limit` is 1 to 100000, default 10000. The reply is `{"tag","start_ms","end_ms","samples":[{"timestamp_ms","value","quality"}]}` in time order.

Aggregates: `GET /api/history/agg?tag=LEVEL&start=<ms>&end=<ms>&step_ms=<ms>&fn=avg,min,max`. At most 10000 intervals; the last one is cut at `end`. Each interval in `"intervals"` carries `start_ms`, `end_ms`, `quality`, and one field per requested function (`null` when there is no data).

| `fn` | Value |
| --- | --- |
| `avg` (default) | Time-weighted average over the good part of the interval. |
| `min` / `max` | Smallest / largest value, including values reconstructed at the interval edges. |
| `count` | Stored good samples in the interval. |
| `first` / `last` / `delta` | First and last stored good sample, and `last - first`. |
| `total` | Time integral divided by `total_unit_ms` (default 1000, so a per-second rate sums to units). |
| `percent_good` | Share of the interval covered by good data. |
| `duration_bad` | Milliseconds with bad quality or no data. |

Between stored samples, `float` tags are drawn as straight lines and `int` and `bool` tags hold their value until the next sample. Swinging-door compression stores exactly the points where the line bends, so the line between them is the recorded signal. The sample before `start` and the first one at or after `end` shape the interval edges. Time after the last stored sample has no data.

Interval `quality` is `Good` when good data covers the whole interval and every sample used is `Good`, `Bad` when the interval has no good data, and `Uncertain` otherwise. Samples with bad, stale, or configuration-error quality are left out of the values.

## Config Reload

A running node takes a new configuration without a restart in three steps: stage, approve, apply. Every step, refusal, and rollback is sealed in the audit chain as `config.stage`, `config.approve`, `config.apply`, `config.rollback`, or `config.refuse`, with the actor, the stager, the approver, the SHA-256 of the running and the new configuration, and the digests of the new catalog and type packs (`new_catalog_sha`, `new_equipment_sha`, null without type packs).

Check a change offline first:

```sh
scadar config diff --config site.yaml --new site-new.yaml
scadar config diff --config site.yaml --new site-new.yaml --json
```

The new file gets the same checks as `check-config`. Equipment is compared after expansion: a changed instance or type shows as the tags, alarms, and points it changes. The text report says when the tag catalog file or a type pack file changed; `--json` carries their digests as `current_catalog_sha`, `new_catalog_sha`, `current_equipment_sha`, and `new_equipment_sha`. Each change is listed under `tag`, `alarm`, `driver`, `write-policy`, or `other`, and marked `safe` or `sensitive`:

| Change | Class | Running node |
| --- | --- | --- |
| Tag `unit`, `faceplate`, `max_age_ms` | safe | applied in place |
| Tag `historian` settings | safe | restart needed |
| Tag added or removed, `name`, `data_type`, `class` | sensitive | restart needed |
| Tag `write_policy` | sensitive | applied in place |
| Alarm added or removed, `hi`, `lo`, `deadband`, `priority` | sensitive | applied in place |
| Alarm `flood_group` | safe | applied in place |
| Driver `poll_ms`, `timeout_ms`, `watchdog_timeout_ms`, OPC UA `sampling_ms` | safe | that driver restarts |
| Driver `kind`, `endpoint`, `unit_id`, `fence_register`, OPC UA settings, point added or removed, point `area`, `address`, `scale`, `offset`, `word_order`, `data`, `node`, `writable` | sensitive | that driver restarts |
| Driver added or removed | sensitive | restart needed |
| `sbo` | sensitive | restart needed |
| `node`, `mode`, `http`, `audit`, `ha`, `auth`, `security`, `opcua_server`, `sparkplug` | sensitive | restart needed |
| `storage`, `siem` | safe | restart needed |
| `catalog` path, `equipment_types` paths | safe | applied in place |

On a running node, with an `engineer` session:

1. `POST /api/config/stage` with the new YAML as an `application/yaml` body. The node validates it, reads the catalog and type packs it names relative to the running configuration's directory, and replies with `id`, `sha`, `catalog_sha`, `equipment_sha` (null without type packs), `current_sha`, `sensitive`, `expires_at_ms`, the `diff`, and a text `report`. Compare `sha` with `sha256sum site-new.yaml`. A change that needs a restart is refused with 409 and the list of such changes.
2. When `sensitive` is true, a different engineer sends `POST /api/config/approve/<id>`. The stager cannot approve their own change.
3. `POST /api/config/apply/<id>`. Sensitive changes without an approval are refused with 409.

Staged configurations expire after 15 minutes. At most 8 are held. Applying one discards the others, because their diffs no longer match the running configuration.

Apply is all or nothing. The node builds the new engine tables and starts the changed drivers first; if any build fails, nothing changes. The engine then swaps in the new tables in one step. Only then do the replaced drivers stop, so the old and new runner of a changed driver poll side by side for a moment. Drivers without changes keep running. Values of a restarted driver keep their last value until its next poll. A write in flight on a replaced driver times out and is reported as failed.

Alarms whose tag still has an alarm keep their state, acknowledgement, and shelve; new limits apply from the next reading. New alarms start normal. Removed alarms are cleared, and the `config.apply` record lists each one with its last state.

`POST /api/config/rollback` makes the previous configuration live again, through the same swap and with the same record. Only one step back is kept, in memory. Rollback goes back to the previous live configuration without a second approval, because it was already approved. Every rollback is audited. A request from a session without config edit is refused with 403 and sealed as `config.refuse` with the actor, the route, and the reason `forbidden`. A staged `catalog` path and each `equipment_types` path must be relative and stay inside the config directory.

The applied configuration is not written to disk. Copy the approved file over the configuration path, so a restart loads it, and check `config.sha` in `/healthz` against `sha256sum` of the file.

`/healthz` reports `config.sha`, `config.catalog_sha`, `config.equipment_sha` (null without type packs), `config.reloads`, and `config.last_reload_ms`.

## WebSocket Feed

Connect to `GET /ws` with a standard RFC 6455 handshake (version 13).

- If an `Origin` header is sent, it must match the `Host` header. Otherwise the server answers 403.
- Authenticate with the bearer header, the session cookie, or the `token` query parameter. The query form is for clients that cannot set headers. URLs are often logged by proxies and servers, so the token can leak into logs. Prefer the cookie or header.
- The first binary message is a snapshot of all tags. Later binary messages are deltas, sent about every `http.tick_ms`.
- With `alarms=1` in the query, text messages `{"type":"alarms","rev":N}` also arrive: one after connecting, then one when the alarm list changes. Fetch `GET /api/alarms` to get the list. Without `alarms=1`, the feed sends only binary messages.
- Each entry is 13 bytes: tag id (u32), value (f64), quality (u8). Messages carry one or more entries. Non-finite values are skipped.
- The server pings every 15 s. A client silent for 30 s is closed with 1001. Client frames must be masked and at most 4096 bytes.
- A client that falls behind is dropped with close code 1008. Reconnect to get a new snapshot.
- On server stop, clients get 1001.

## Incident Bundle

An incident bundle is one signed JSON file covering a time window. Hand it to an investigator, who checks it offline with `scadar-verify`.

Export from a running node (role `auditor`, the role that holds audit export):

```sh
curl -s -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d '{"from":"2026-12-01T08:00:00Z","to":"2026-12-01T09:00:00Z"}' \
  http://node:8080/api/incident/export > bundle.json
```

Export from a stopped node, reading its store directly:

```sh
scadar incident-export --config site.yaml --from 2026-12-01T08:00:00Z \
  --to 2026-12-01T09:00:00Z --out bundle.json --actor alice
```

Stop the node first. The command probes `http.bind` (resolving a host name and trying every address) and refuses while a node answers or when the bind cannot be resolved, but the probe is best effort and does not replace stopping the node. It also refuses when `--out` exists and while the critical spill holds audit records not yet in the store; start the node once to deliver them. It prints the public key to pin.

Verify, pinning the node's audit public key obtained out of band:

```sh
scadar-verify --trust-root <node audit public key hex> bundle.json
```

`scadar-verify` checks that the first record links to the anchor hash in the manifest, every hash link and record signature, the Merkle root, the digest of every snapshot, and the manifest signature. Any change fails with the reason.

What the bundle holds:

| Part | Content |
| --- | --- |
| `records` | Every audit record from the first to the last whose timestamp is in the window, with no gap. Forwarded security events are audit records, so they are here. |
| `manifest` | Window, anchor hash (the record before the slice), Merkle root, head hash, snapshot digests, Ed25519 signature by the node's audit key. |
| `snapshots.node` | Node id, site, mode, scadar version, export time, actor, channel, signing key id and public key. |
| `snapshots.config` | SHA-256 of the configuration file bytes and of the tag catalog bytes, and the tag count. |
| `snapshots.assets` | Per driver: id, kind, endpoint (credentials, query, and fragment removed), Modbus unit id, OPC UA namespace indexes, point count. |
| `snapshots.security_events` | Sequence, time, and type of each `security.*` record in the slice. |
| `snapshots.time_sync` | Clock-step and time-sync records in the slice; active clock conditions when exported from a running node. |
| `snapshots.health` | The health report at export, without drivers' free-text last errors; marked not observed for an offline export. |

Not included: the configuration and catalog text, the signing seed, the pair secret, passwords, historian samples, and security events the rate limiter folded into summary records (the summary records are included). Events a SIEM sink dropped are still in the audit chain.

The offline command writes the bundle file first (synced, then renamed into place without overwriting) and appends the record only afterward; if the append fails, the file is removed. Every export seals an `incident.export` audit record naming the actor, channel, window, record count, and the SHA-256 of the bundle file.

Limits, under `incident` in the configuration:

| Key | Default | Meaning |
| --- | --- | --- |
| `max_records` | `100000` | A window holding more audit records is refused; narrow it. |
| `deadline_ms` | `10000` | Longest store read; a slower export is refused. |

A window that spans a change of the audit signing key is refused, because the bundle carries only the current key.

## SIEM Sink

Set `siem.sink`:

| Value | Behaviour |
| --- | --- |
| `stderr` (default) | One RFC 5424 line per security event on standard error. Under systemd it goes to the journal. |
| `udp:ADDR` | One RFC 5424 datagram per event to `ADDR` (for example `udp:10.0.0.5:514`). Send errors drop the event. |

The sink never blocks the engine. Dropped events are counted in the health detail (`siem_dropped`). The `security.aggregator` section limits repeated events (`window_ms`, `max_per_window`, `max_keys`).

## Upgrade

1. Run `scadar check-config` with the new binary against the current config, as the service user so it can read the user store.
2. Stop the node and wait for a clean exit.
3. Back up the database (`storage.db_path`, plus `-wal` and `-shm` files if present), the spill file, the user store, the config, the catalog, and the signing seed.
4. Replace the binary.
5. Start the node. Read the start line and check `/readyz`.

Older archive and database versions are refused, not silently re-signed. Read the changelog before upgrading.

## Troubleshooting

| Symptom | Cause | Action |
| --- | --- | --- |
| `must be within 250..=500` at `http.tick_ms` | Tick outside range. | Set a value from 250 to 500. |
| `http.bind` must be a socket address | Host name or missing port. | Use `IP:port`, for example `0.0.0.0:8080`. |
| `expected 'env:VAR' or 'file:PATH'` | A secret field holds a literal value. | Use a secret source. |
| secret file insecure | Seed file mode wider than `0600`. | `chmod 600` the file. |
| env variable unavailable | `env:` secret not set for the service. | Set it in the unit environment. |
| `audit signer seed` error | Seed is not 64 lowercase hex characters. | Generate a new 32-byte seed in hex. |
| `user store ...: mode ... grants group or other access; chmod 600 it` | Store file mode too wide. | `chmod 600` the store. |
| `no password on stdin` | `add-user` got an empty first line. | Pipe the password in. |
| `password line longer than 1024 bytes` | Password line too long. | Use a shorter password. |
| `stop file ... already exists; remove it first` | Old stop file left behind. | Remove it, then start. |
| `http.tls: ...: mode ... grants group or other access` at start | HTTPS key file mode too wide. | `chmod 600` the key file. |
| `http.tls: ...: no CERTIFICATE item` at start | `cert` is not a PEM certificate chain. | Point `cert` at the PEM chain, leaf first. |
| Browser shows a certificate warning | The certificate is not from a CA the station trusts, or names another host. | Use a certificate from your CA for the name in the address bar. |
| `warning: http.tls is not set and http.bind ... is not loopback` | The web API runs in clear text on the network. | Set `http.tls`. |
| `http server: io: ...` at start | Port in use or no right to bind. | Change `http.bind`. Ports below 1024 need `CAP_NET_BIND_SERVICE`. |
| `/readyz` returns 503 right after start | No engine step yet, or the last store write failed. | Wait one tick. Then check `scadar_storage_failures_total` and the disk. |
| `scadar_storage_degraded` is 1, spill grows | The database is unwritable or full. | Fix disk space and permissions. The spill drains on its own. Do not delete it. |
| Login always 401 | Wrong password, or account in backoff after failed attempts. | Wait out the backoff (default starts at 2 s after 3 failures, capped at 5 min). Check SIEM events. |
| Login works but changes to users do not show | The store is read at start. | Restart the node. |
| `shutdown was not clean` | A thread missed its deadline, or critical records stayed only in memory. | Read the JSON report. Check `last_error`. Start again and check the spill drains. |
| `peer unreachable: ...` in `ha.peer.last_error`, `scadar_ha_peer_up` is 0 | Peer is down, wrong `peer_url`, or a firewall blocks the port. | Check the peer process and the address. Both nodes serve the lease on `http.bind`. |
| `peer lease failed authentication`, `rejected` count rises | `peer_secret` differs between the nodes, or the reply was altered. | Set the same secret on both nodes and restart them. |
| `peer lease from 'X' where 'Y' was expected` | `peer_id` does not match the peer's `node.id`. | Fix `ha.peer_id`. |
| `peer clock differs by N ms, more than M ms` | Node clocks are not synchronized. | Fix NTP on both hosts. Raise `clock_skew_margin_ms` only if the drift is understood. |
| `peer answered status 404` | The peer is not configured as a pair. | Set `ha.mode: pair` on the peer. |
| Control requests return 409 on one node | That node is the standby. | Use the leader. Check `scadar_ha_leader`. |
| Neither node leads | Each blocks the other, or both are fenced or have too few PLCs reachable. | Check `ha.peer` state, `min_plc_reachability_pct`, and the PLC links. |
| `ha.config.lease_duration_ms` must be at least 3 x `ha.poll_ms` | Lease too short for the poll period. | Raise the lease or lower `poll_ms`. |
| WebSocket 403 `cross-origin websocket` | `Origin` does not match `Host`. | Make the proxy pass the original `Host`. |
| WebSocket closed with 1008 | The client fell behind. | Reconnect. Check client load. |
| 503 `engine reply timed out` | Engine was busy. | Check the audit log before repeating the action. |
