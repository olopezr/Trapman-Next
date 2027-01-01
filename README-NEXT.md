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
- Initial MITRE ATT&CK technique hypotheses.
- Versioned privacy-minimized event envelope and bounded local spool primitive.
- HMAC-signed federation batch primitive.
- Scoped synthetic honeytoken primitive.
- ECS/CEF formatters that do not transmit data.
- Rust standard-library TCP decoys for SSH banner, SMTP greeting/limited commands Redis PING/INFO-only behavior, PostgreSQL startup error response, and DNS NXDOMAIN.

## Run

Existing HTTP application:

```bash
npm test
npm start
```

Replay a telemetry JSON array:

```bash
node scripts/replay.js data/sample-events.json
```

Rust protocol decoys:

```bash
cd protocol-emulators
cargo run --release
```

Defaults bind the decoy ports to all interfaces. Run them only in a dedicated isolated
network namespace or container. Configure `DECOY_BIND` to a specific isolated interface
and `DECOY_PORTS` to select ports. The Rust service never executes commands, authenticates
real users, relays mail, runs database queries, or proxies traffic.

## Important limitations

The protocol sidecar currently implements only SSH identification, a restricted SMTP
greeting/command response, and a tiny Redis RESP-like PING/INFO decoy. It does not yet
implement DNS or PostgreSQL wire-protocol emulation. SIEM modules format events but do not
send them. Federation signs batches but does not implement a network collector or mTLS.
These are explicit follow-up tasks, not hidden claims of completeness.
