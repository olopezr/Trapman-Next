# Trapman Next

Trapman Next is a defensive fork of [Trapman](https://github.com/colombo-77/Trapman),
retaining its Apache-2.0 license and attribution. It preserves the upstream low-interaction
HTTP maze while adding a security-focused roadmap and modular intelligence foundations.

## Current branch

The `feat/security-hardening` branch contains:

- Node.js 24 LTS container baseline.
- Non-root, read-only, capability-free container and bounded resources.
- Docker internal network to deny container-originated external connectivity.
- CI workflow and weekly Dependabot updates.
- Per-session, bounded visitor classification with confidence and evidence.
- Initial MITRE ATT&CK technique hypotheses with confidence and evidence fields.
- Versioned privacy-minimized event envelope and bounded local JSONL spool, wired into the HTTP request path.
- HMAC-signed federation batches and an opt-in HTTP collector (place behind an mTLS reverse proxy for remote sensors).
- Scoped synthetic honeytokens, CLI issuance/inspection, and request-time detection of their reuse.
- ECS/CEF formatters and an opt-in forwarder running in a separate container with dedicated outbound network access.
- Per-session intelligence is attached to existing telemetry; privacy-minimized v1 events are also written to a bounded JSONL spool.
- Rust standard-library TCP decoys for SSH banner, SMTP greeting/limited commands, Redis PING/INFO-only behavior, PostgreSQL startup error response, and DNS NXDOMAIN.

## Run

Existing HTTP application:

```bash
npm test
npm start
```

Issue and inspect synthetic honeytokens (uses the deployment secret in `data/secret`):

```bash
npm run honeytoken -- issue gitlab
npm run honeytoken -- inspect ht_gitlab_...
```

Evaluate labelled JSONL sessions with the AI Lab:

```bash
npm run ai-lab -- data/labelled-events.jsonl
```

Replay a telemetry JSON array:

```bash
node scripts/replay.js data/sample-events.json
```

Rust protocol decoys (included in Compose):

```bash
docker compose up --build
```

Optional federation collector (use a long random secret; put a separately managed mTLS reverse proxy in front for remote sensors):

```bash
export TRAP_FEDERATION_SECRET="$(openssl rand -hex 32)"
docker compose --profile federation up --build federation-collector
```

Optional SIEM forwarder (configure an HTTPS ingestion endpoint and token; only this separate service receives outbound network access):

```bash
export TRAP_SIEM_URL='https://siem.example/ingest'
export TRAP_SIEM_TOKEN='replace-me'
export TRAP_SIEM_FORMAT=ecs # or cef
docker compose --profile siem up --build siem-forwarder
```

Defaults bind the decoy ports to all interfaces. Run them only in a dedicated isolated
network namespace or container. Configure `DECOY_BIND` to a specific isolated interface
and `DECOY_PORTS` to select ports. The Rust service never executes commands, authenticates
real users, relays mail, runs database queries, or proxies traffic.

## Important limitations

The protocol sidecar implements only narrow synthetic interactions, not full protocol compatibility. PostgreSQL returns an error after startup and DNS always returns NXDOMAIN. The forwarder sends ECS/CEF over HTTPS to a configured generic ingestion endpoint; native vendor-specific Wazuh/Elastic/Sentinel connectors are not included. It runs separately on an opt-in egress network. The federation HTTP collector verifies timestamped, replay-protected HMAC-signed batches but does not terminate TLS or provide mutual TLS itself. Put it behind a separately managed mTLS reverse proxy before accepting remote sensors.
