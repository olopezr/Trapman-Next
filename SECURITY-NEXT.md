# Trapman Next — security architecture and delivery status

Trapman Next is a defensive, low-interaction deception fork of [Trapman](https://github.com/colombo-77/Trapman).
It retains the upstream Apache-2.0 licence and attribution. It must not become a general-purpose
proxy, shell, real database, mail relay or industrial-control system.

## Security defaults

- Node.js 26.x runtime; reassess the supported LTS line during each release.
- The HTTP app and protocol decoys run as non-root, with read-only root filesystems, dropped
  Linux capabilities, no-new-privileges, bounded tmpfs, process, CPU, memory and log limits.
- The honeypot and protocol sidecar are attached to an internal Docker network with no default
  outbound route. SIEM and federation forwarders are separate opt-in workloads with distinct
  outbound networks.
- Host-published application, dashboard, collector and decoy ports bind to 127.0.0.1 in the
  supplied Compose configuration. The dashboard is not an Internet-facing administration API.
- Full request capture is off unless TRAP_CAPTURE=1 is explicitly enabled.
- Synthetic secrets only. Never put real cloud, mail, directory, database or production
  credentials into the deception world or test fixtures.

## Trust boundaries

1. **Untrusted visitor to HTTP edge:** method/body limits, timeouts, rate/concurrency controls
   and deliberately configurable reverse-proxy trust. Forwarding headers are not trusted by
   default.
2. **HTTP edge to deception engine:** deterministic synthetic responses; visitor input must not
   select filesystem paths, load modules, execute commands or initiate outbound fetches.
3. **Runtime to event storage:** versioned event envelope, raw payload excluded, bounded queue,
   mode-restricted files, 30-day default retention and oldest-first compaction at the byte cap.
4. **Sensor to federation collector:** HMAC-signed batches, per-sensor key option, timestamp
   freshness, durable replay state, one-way event transfer and correlation using HMAC-derived
   address fingerprints rather than storing raw addresses in the correlation index.
5. **Sensor to SIEM/SOAR:** separate opt-in forwarders, HTTPS for remote destinations, bounded
   ingestion batches, durable cursors and at-least-once delivery. Duplicate sends can happen when
   a remote system accepts data but its response is lost.
6. **Operator to dashboard:** dashboard authentication and loopback-only host publishing by
   default. Use VPN/SSH tunnel or a separately managed authenticated reverse proxy for remote
   administration.

## Implemented components

| Component | Current delivery | Security boundary / limitation |
|---|---|---|
| HTTP deception engine | Existing deterministic synthetic network and service world | Low-interaction only; no real backend |
| Decoy MCP server | Optional (`TRAP_MCP=1`): discovery, handshake and two read-only tools over synthetic data | No execution, outbound requests or resources; tool arguments are not stored in events |
| Protocol decoys | Rust worker-pool sidecar: SSH, SMTP, IMAP, MySQL, Modbus, PostgreSQL, Redis and DNS that refuse every login and action; one JSON log line per connection | Fixed workers, bounded queue and session length; nothing authenticated or executed, passwords dropped; the web side reads their log from a shared volume (read-only there) and accepts only known names and addresses |
| Event pipeline | trapman.event/v1, local JSONL spool, bounded queue, rolling byte cap and age retention | Source IP and user agent remain personal data; raw body excluded unless separate capture is enabled |
| Dashboard | Event, visitor and ATT&CK hypothesis counters; bounded incident register with an authenticated JSON API | No SIEM and no incident UI; one shared token, not role-based access control; decisions are recorded, never executed |
| Intelligence | Per-session classification, evidence/confidence and initial ATT&CK mapping | Heuristic signals only; not actor attribution or proof of compromise |
| Honeytokens | Scoped HMAC-protected synthetic tokens, CLI issuance/inspection and request-time detection | Token scope is retained; raw token is not emitted in normalized event |
| Federation | Sender, signed batches, per-sensor HMAC keys, durable replay store, freshness validation and persistent HMAC-based cross-sensor correlation | Collector is HTTP; deploy behind a TLS/mTLS reverse proxy for remote sensors; key provisioning/rotation remains operator-managed |
| SIEM/SOAR | ECS, CEF, Elasticsearch/OpenSearch bulk, Splunk HEC, Sentinel DCR, TheHive, MISP and bounded Wazuh JSONL file output | Endpoint versions, schemas, API permissions and tenant acceptance must be validated in the target environment |
| Threat sharing | STIX 2.1 bundle export and TAXII 2.1 push/status polling | Public IPs only by default; indicators are suspicious observations, not verified malicious infrastructure |
| AI Lab | Offline labelled JSONL replay and visitor classification | Not a full autonomous-agent orchestration framework or benchmark lab |

## Operational privacy and retention

Default event data path: data/events-v1/events.jsonl.

- TRAP_EVENT_RETENTION_DAYS: default 30; allowed integer range 1–3650.
- TRAP_EVENT_MAX_MB: default 64 MiB; allowed integer range 1–4096.
- Federated collector spool: default 256 MiB and 30 days; configured by TRAP_COLLECTOR_EVENT_MAX_MB and TRAP_COLLECTOR_EVENT_RETENTION_DAYS.
- Queue defaults: 4,096 records and 8 MiB.
- Event file mode 0600; event directory mode 0700.
- Records are removed when expired and oldest records are compacted when the byte cap is reached.
- When the queue is full or a single record exceeds the configured limits, the event is dropped
  and counted; monitor the dashboard metrics.

IP addresses, user agents, cookie/session values and correlation identifiers may be personal
data. Define a lawful basis, purpose, access policy, retention period and deletion process before
collecting or exporting telemetry. HMAC pseudonymisation does not make data anonymous. The
separate full-capture feature must stay off unless there is a documented operational need and
appropriate access and deletion controls.

## Federation controls

- Configure a unique stable TRAP_SENSOR_ID per sensor.
- Use one high-entropy secret per sensor via TRAP_FEDERATION_KEYS_JSON where practical.
- Use a separate long-lived TRAP_FEDERATION_CORRELATION_SECRET; protect and back it up.
- Replay identifiers are kept durably for seven minutes to cover the five-minute maximum batch age plus allowed future clock skew. Correlation
  state has a bounded entry count and 30-day expiry. The federated event spool defaults to a 30-day
  retention and 256 MiB size cap, independently configurable from sensor spools.
- Invalid or corrupt state files cause the process to fail closed; restore valid protected
  state rather than deleting it to bypass replay protection.
- Do not expose port 9192 directly. Put a TLS/mTLS reverse proxy in front of the HTTP collector
  for remote federation. The shipped Node collector does not terminate TLS or mTLS itself.

## SIEM/SOAR controls

- Public endpoints must use HTTPS. HTTP is accepted only for loopback development.
- Use narrow API tokens with least privilege; store secrets in a managed secret store or Docker
  secrets for production rather than committing them to repository files.
- Elasticsearch/OpenSearch bulk errors and endpoint HTTP errors do not advance the forwarder
  cursor. Delivery is at least once, so downstream event-ID de-duplication is recommended.
- Wazuh mode writes bounded JSONL to a named volume; it does not install a Wazuh agent or deploy
  custom decoder/rule files.
- Sentinel DCR OAuth client credentials are cached and refreshed before expiry. Validate the
  stream schema and required DCR permissions against the target Azure tenant.
- MISP source IP attributes default to to_ids=false; analysts should review observations before
  turning them into detection or blocking indicators.

## CI, supply chain and validation

The PR workflows perform:
- Node.js syntax checks and the complete Node test suite.
- A deterministic suspect simulation with a fixed seed.
- Rust tests and compilation.
- Docker Compose model validation and builds for the app, protocol sidecar, SIEM, federation and
  Wazuh profiles.
- Trivy filesystem checks for critical vulnerabilities, secrets and misconfiguration.
- SPDX SBOM generation as a CI artifact.

A green CI run is a necessary gate, not a penetration test, external audit, proof of protocol
fidelity or production security certification. Review Trivy output and the SBOM before release;
scan container images in the target registry and patch base images/dependencies regularly.

## Remaining production acceptance work

- External threat-model review and penetration test of the actual deployed host/network.
- Fuzzing of HTTP parsing, Rust TCP/UDP decoys and malformed federation batches.
- Live tenant integration tests for each enabled SIEM/SOAR/TAXII endpoint and credential scope.
- TLS/mTLS reverse proxy deployment, certificate lifecycle and per-sensor key rotation runbook.
- Wazuh agent mounting, decoder/rule configuration and alert testing.
- Restore drills for the event spool, federation replay state and correlation state.
- Release-image scanning, signed container artifacts and release promotion policy.
- Privacy/legal review of monitoring purpose, retention and sharing, especially where source IPs
  and user agents are exported to third parties.

Do not describe the project as production-ready solely because CI passes. Keep public sensor
deployment gated on the target environment's firewall, privacy, integration and recovery review.
