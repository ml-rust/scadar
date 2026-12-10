# Threat Model

This page lists what `scadar` protects, where trust changes, which controls exist in code, and which risks remain.

## Assets

| Asset | Why it matters |
| --- | --- |
| Audit chain | Evidence of who did what. Must show tampering. |
| Setpoint and command writes | They change the physical process. |
| Credentials | Passwords, session tokens, the user store. |
| Signing seed | Whoever holds it can sign audit records. |
| Historian data | Process history used for decisions. |

## Trust Boundaries

| Boundary | Trust |
| --- | --- |
| Field network (PLCs, Modbus TCP) | Untrusted transport. Modbus TCP has no authentication. |
| Operator network (browsers, API clients) | Authenticated by login. The transport is plain HTTP. |
| Peer node (HA pair) | Plain HTTP link. Each reply is authenticated by an HMAC under a shared secret. |
| SIEM | Receives events one way, over standard error or UDP. |
| Host (files, environment) | Trusted. File modes protect secrets and the user store. |

## Threats and Controls

| Threat (STRIDE) | Control in code |
| --- | --- |
| Spoofing: stolen or guessed login | Passwords are hashed with Argon2id and a random salt. Engineer and admin accounts also need a one-time TOTP code at web login, by default; wrong codes count toward the same backoff and a code works once. Failed remote logins trigger a growing backoff. A locked account answers like a wrong password, so responses do not reveal that an account exists. A failed-login burst detector raises security events. |
| Spoofing: session theft | Tokens are 32 random bytes. The session table holds only an HMAC of each token under a key made at start. The cookie is `HttpOnly` and `SameSite=Strict`, and `Secure` with `http.tls`. Idle sessions fall back to viewer. Sessions end after 12 hours. |
| Spoofing: stale writer after failover | Every write carries a fencing term from the HA controller. Each node mints terms from its own slot (one even, one odd), so two nodes never hold the same term. A driver with `fence_register` writes the term into a PLC holding register, and the PLC refuses a lower term once a higher one has written. |
| Spoofing: fake or replayed peer lease | The lease reply carries an HMAC-SHA256 under the pair secret (compared in constant time). The poller checks its own random nonce, the configured peer id, and the clock difference. A reply that fails any check is rejected and counted. |
| Tampering: edit of history | Audit records form a SHA-256 hash chain with Ed25519 signatures and sealed manifests. `scadar-verify` checks an archive offline against a pinned trust root. |
| Tampering: malformed or smuggled HTTP | The parser refuses `Transfer-Encoding`, duplicate or non-numeric `Content-Length`, folded headers, control characters, and non-UTF-8 heads. Head and body sizes are capped. |
| Tampering: cross-site request or WebSocket hijack | The WebSocket upgrade refuses an `Origin` that differs from `Host`. POST bodies must be `application/json`, so plain HTML forms cannot submit them. The cookie is `SameSite=Strict`. |
| Repudiation | Logins, operator actions, audit exports, and stops are written to the audit chain. A session is not issued until its login record is queued. |
| Information disclosure: secrets | Secrets come from `env:` or `file:` sources. Files must be mode `0600` or `0400`. Secret values are cleared from memory after use. The user store must be mode `0600`. Passwords are cleared after hashing. |
| Denial of service: slow clients | Per-read socket timeouts and a total request deadline (10 s), which also bounds the TLS handshake, stop slowloris. A connection cap (`http.max_clients`) and a session cap bound resources. Slow WebSocket clients are dropped. |
| Denial of service: storage outage | Critical records move to a spill file when the database fails. They are delivered in order after recovery. Telemetry is the only data that can be dropped. |
| Denial of service: log flooding | The security aggregator limits repeated events per key and window. Failed-login audit events are bounded by a queue. Overflow is counted in `scadar_auth_events_dropped_total`. |
| Elevation of privilege | Role-based permissions are checked on every request and again in the engine for each action. Writes pass a write authorizer. Select-before-operate and second-approver rules apply where configured. |

## Residual Risks and Non-Goals

| Item | Today |
| --- | --- |
| Web API without `http.tls` | Traffic, passwords, and tokens travel in clear text. Set `http.tls`, or bind scadar to loopback behind a TLS reverse proxy. A non-loopback bind without `http.tls` logs a warning and shows `http.cleartext_remote` in health. Certificates are read at start; renewing one needs a restart. |
| Modbus TCP has no authentication | Anyone on the field network can talk to the PLC. Segment and filter that network. |
| `/ws?token=` | The token in the URL can appear in proxy and access logs. Use the cookie or bearer header where possible. |
| Health and metrics are open | `/healthz`, `/readyz`, and `/metrics` need no login. Restrict them at the proxy or by network. |
| Lockout state is in memory | Backoff counters are not a durable record. Treat them as reset on restart. |
| Peer link is not encrypted | The lease is signed, not secret. It shows role, term, and lease time to anyone on the path. The MAC gives integrity and freshness only. Put the link on a dedicated network or VLAN. `/api/ha/lease` needs no login, so restrict it at the network. |
| Pair secret | Anyone holding it can forge a lease. Use a random value of at least 16 bytes in a `0600` file, and the same value on both nodes only. |
| No witness | A partition can leave both nodes leading. Their terms differ. The PLC fence register is the hard guarantee: it refuses the lower term. A driver without `fence_register` has no such protection, so set it on every driver. |
| Partial state replication | With `mtls`, alarm acknowledgements, shelving, and out-of-service state follow the leader to the standby, accepted only from the authenticated peer at the current leader term. Each node still has its own database, audit chain, user store, sessions, and select-before-operate selections; a failover cancels pending selections. With `hmac` nothing is replicated. |
| Seed on the same host | A host compromise exposes the signing seed. Verification still needs the pinned root key held elsewhere. |
| Software is not a safety system | Interlocks and trips belong in PLC logic and hardwiring. |
