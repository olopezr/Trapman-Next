# Trapman Next — security and engineering plan

This fork preserves the upstream Apache-2.0 license and attribution. It is a defensive,
low-interaction deception system: simulated services must never become general-purpose
proxies, shells, real databases, or exploit execution environments.

## Security defaults

- Full request capture stays disabled unless `TRAP_CAPTURE=1` is explicitly set.
- The dashboard is bound to loopback by default and Compose publishes it only on host
  loopback. Do not expose it directly to the Internet.
- The Compose service is non-root, read-only, drops Linux capabilities, enables
  `no-new-privileges`, has resource limits, and uses an internal Docker network to
  deny outbound connectivity.
- Runtime is pinned to the Node.js 24 LTS major line. Re-evaluate the supported LTS
  line during each release; do not blindly move to a Current release.
- Never store real credentials in fixtures, test data, logs, or generated company data.

## Trust boundaries

1. **Untrusted visitor → HTTP edge:** bound request size, method, concurrency, rate,
   header/body parsing and timeouts. Do not trust forwarding headers unless the
   proxy trust setting is deliberately enabled.
2. **HTTP edge → deception engine:** only deterministic synthetic data; no filesystem
   paths, command execution, dynamic module loading or outbound fetches derived from
   visitor input.
3. **Runtime → persistent data:** append-only bounded telemetry, restrictive file
   permissions, explicit retention and capture consent.
4. **Sensor → analytics/SIEM:** export only sanitized events over an explicitly
   configured egress path. The default honeypot runtime remains egress-denied.
5. **Dashboard → operator:** read-only access, separate authentication, loopback-only
   by default, and no raw capture access unless explicitly authorized.

## Planned components

| Component | Implementation direction | Safety invariant |
|---|---|---|
| Deception engine | Existing deterministic world and service registry | Synthetic responses only |
| Protocol emulators | Separate Rust sidecars for SSH banner/auth simulation, SMTP, DNS and Redis/PostgreSQL wire-protocol decoys | No shell, query execution, relay, or real credential validation |
| Event pipeline | Versioned JSON event envelope; local spool first | Bounded queues and backpressure |
| Intelligence | Confidence-scored behavior classification and MITRE ATT&CK technique tags | Label evidence, never claim attribution |
| SIEM | Optional Wazuh, Elastic/OpenSearch and Sentinel adapters | Export sanitized events only |
| Federation | Sensor identity, signed batches, mTLS collector | One-way telemetry; no remote control plane |
| Honeytokens | Synthetic, scoped credentials and callback markers | Callbacks must not contact arbitrary visitor-supplied URLs |
| AI Lab | Replay harness and scripted agent benchmarks | Isolated test network and synthetic targets |

## Operational checklist

- Keep the dashboard private; use a VPN or SSH tunnel for remote administration.
- Run the honeypot in a dedicated VM or network segment, not on a workstation LAN.
- Add an upstream firewall policy denying egress even when Docker networking changes.
- Rotate the deployment secret using the documented reset procedure and protect backups.
- Treat IP addresses, user agents, cookies and payload captures as potentially personal
  data. Define a lawful basis, access controls, retention period and deletion process
  before enabling full capture.
- Scan images and dependencies, generate an SBOM, sign release artifacts and test
  upgrades before production deployment.

## Delivery status

The initial hardening commit updates the container runtime and deployment boundary and
adds CI. Protocol emulators, external SIEM adapters, federation, signed event transport,
retention automation and the AI Lab remain follow-on implementation work; this document
is not a claim that those components are already implemented.
