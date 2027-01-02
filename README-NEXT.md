# Trapman Next

Trapman Next is a defensive, low-interaction deception fork of [Trapman](https://github.com/colombo-77/Trapman).
It retains the upstream Apache-2.0 licence and attribution. It is designed for isolated security
monitoring, defensive deception and repeatable tests of automated visitors. It is not a production
SSH, mail, database or industrial-control server.

## What is included

- Node.js 26 runtime and hardened Docker defaults: non-root, read-only root filesystem, dropped
  Linux capabilities, no-new-privileges, bounded CPU/memory/PIDs/logs and an internal network.
- Privacy-minimised trapman.event/v1 JSONL events, bounded queues, rolling byte-cap compaction,
  configurable time retention and an operator dashboard with visitor and ATT&CK summaries.
- Per-session visitor classification with evidence and confidence. Behaviour counts before the
  user-agent: `agent-or-hands-on` (follows leaked tokens and pauses to read, by the same rule as the
  dashboard diagnosis), `clue-following-script`, `wordlist-scan`; also `declared-ai-crawler`,
  `mcp-client`, `automation-or-script`, `interactive-explorer` and `unknown`. ATT&CK identifiers are
  heuristic hypotheses, not proof of compromise, attribution or actor identity.
- Scoped synthetic honeytokens with CLI issue/inspect and request-time detection. Only the token
  scope is retained in the normalized event; the raw honeytoken is not exported.
- Rust low-interaction protocol decoys with limited connections per source and port:
  SSH, SMTP, IMAP, MySQL, Modbus/TCP, PostgreSQL, Redis and DNS, each refusing like an ordinary server
  and logging the probes (see protocol-emulators/README.md).
- HMAC-signed sensor federation with a sender, per-sensor key support, durable replay state,
  timestamp validation and HMAC-based cross-sensor correlation that does not persist source IPs.
- SIEM/SOAR output adapters for ECS, CEF, Elasticsearch/OpenSearch bulk, Splunk HEC, Microsoft
  Sentinel DCR, TheHive alerts, MISP events and Wazuh-compatible JSONL file output.
- STIX 2.1 indicator export and TAXII 2.1 collection push.
- A basic labelled-session replay/classification AI Lab, tests, Dependabot and CI/security workflows.

## Requirements and local development

- Node.js 26.x for the application, scripts and tests.
- Rust stable for the protocol sidecar.
- Docker Engine with Docker Compose v2 for container builds.

~~~bash
npm run check
npm test
cd protocol-emulators
cargo test --locked
cargo check --locked
cd ..
docker compose config --quiet
~~~

Start the default HTTP honeypot and protocol decoys:

~~~bash
docker compose -f compose.yml -f compose.publish.yml up --build
~~~

The network of `compose.yml` alone is internal: nothing leaves it, and Docker publishes none of its
ports either, so no visitor gets in. `compose.publish.yml` (Docker Compose 2.24 or later) turns it into
a bridge without address translation, which is not a firewall. On the host, also drop what the
containers start themselves, and make these rules survive a restart:

~~~bash
sudo iptables -I DOCKER-USER -i trapman0 ! -o trapman0 -m conntrack --ctstate NEW -j DROP
sudo iptables -I INPUT -i trapman0 -m conntrack --ctstate NEW -j DROP
~~~

Host ports are published on 127.0.0.1 only. To expose sensors, say so in your shell or in a `.env`
file beside compose.yml, with the address to publish on, and enforce an upstream firewall or network
segment:

| Variable | Opens |
|---|---|
| `TRAP_PUBLISH_ADDRESS` | the maze, port 8088. Behind a reverse proxy on the same host, leave it unset |
| `DECOY_PUBLISH_ADDRESS` | the protocol decoys |

The dashboard (9091) has no such variable: do not expose it to the Internet, and use a VPN or SSH
tunnel for remote operator access.

The settings of the maze pass to the container the same way, and only when set: `TRAP_DOMAIN`,
`TRAP_SCHEME`, `TRAP_PUBLIC_PORT`, `TRAP_TRUST_PROXY`, `TRAP_COMPANY`, `TRAP_TOKEN_PREFIX`,
`TRAP_PROFILE`, `TRAP_PORTAL`, `TRAP_LANGUAGE`, `TRAP_EPOCH`, `TRAP_ALLOW`, `TRAP_RATE`,
`TRAP_BURST`, `TRAP_MAX_ACTIVE`, `TRAP_DELAY_MS`, `TRAP_MAX_LOG_MB`, `TRAP_CAPTURE`,
`TRAP_MAX_CAPTURE_MB`, `TRAP_ADAPT` and `TRAP_FIREWALL`. Set `TRAP_TRUST_PROXY=1` only behind a proxy
that visitors cannot go around: otherwise they choose the address that is recorded for them.

## Decoys and helpers on a server without Docker

On a server that `deploy/setup.sh` has set up, each of these is a step of its own:

~~~bash
sudo bash /opt/trapman/deploy/decoys.sh            # opens the decoy ports to the Internet
sudo bash /opt/trapman/deploy/forwarder.sh siem    # or federation, wazuh, blocklist
~~~

`decoys.sh` builds the decoys with the system's Rust (or takes a program built elsewhere as its
argument), runs them as their own user, and keeps that user from starting connections with an nftables
rule. `forwarder.sh` writes `/etc/trapman-<name>.env` on its first run; fill it in, with the variables
of the sections below, and run it again. The SIEM and federation forwarders may reach only the
addresses in `TRAP_FORWARD_ALLOW`; the Wazuh and blocklist helpers have no network at all.
`cross-sensor.js` in `src/intel` is a library that only the tests use: the dashboard shows the
correlations of the federation collector.

## Protocol ports and safety model

| Port | Decoy | Deliberately unsupported |
|---:|---|---|
| 2222/TCP | SSH banner and algorithm list | Key exchange, authentication, shell, SFTP, forwarding |
| 2525/TCP | SMTP session that refuses relay and DATA | AUTH, delivery, relay |
| 1143/TCP | IMAP session where every login fails | Mailbox/message access |
| 13306/TCP | MySQL greeting and "access denied" | SQL, database |
| 1502/TCP | Modbus/TCP exception response | Register reads/writes and device control |
| 25432/TCP | PostgreSQL password request and refusal | SQL parser, database |
| 26379/TCP | Redis that requires a password | Data, scripts, modules, replication |
| 5353/UDP | DNS REFUSED | Recursive resolution, zones, forwarding |

The emulators do not execute commands, authenticate real accounts, relay mail, run queries, write
industrial registers or proxy traffic. The TCP listeners limit the connections of each source and
port; a scan cannot create an unbounded number of threads. They bind all interfaces inside the
container so the Compose network can reach them, while the example host bindings stay on loopback.
Use only on a dedicated, isolated deception segment.

## Events, retention and dashboard

The default event spool is:

- File: data/events-v1/events.jsonl
- Retention: 30 days (TRAP_EVENT_RETENTION_DAYS, integer 1–3650)
- Capacity: 64 MiB (TRAP_EVENT_MAX_MB, integer 1–4096)
- Bounded in-memory queue: 4,096 records / 8 MiB
- File mode: 0600; containing directory: 0700

Old records are removed by age, and oldest first when the byte cap is reached: the file is then
trimmed to 90% of the cap, so it is not rewritten for every new event. Expired records are removed
in batches and can stay up to an hour past their date. The file is read in pieces, never whole. If the
queue is full or one record exceeds the configured capacity, the record is dropped and counted;
monitor the dashboard event metrics. The threat-intelligence panel also shows the mean
classifier confidence and a four-band confidence distribution, calculated from retained events
and rebuilt when the spool is pruned. These are heuristic model-confidence summaries, not
calibrated probabilities or evidence of malicious intent. Configure a longer or shorter period
based on your lawful basis and retention policy.

Classifier user-agent matching is session-wide: an earlier scripted client identifier is
not lost when the final request changes its user-agent. AI crawler classification requires a
known crawler identifier (for example GPTBot or ClaudeBot); generic vendor names and the word
"agent" are not sufficient. User-agent strings are self-declared and can be spoofed, so these
labels remain heuristic observations rather than verified identities.

The normalized event contains request metadata, source IP/user-agent, visitor classification,
confidence, defensive activity, ATT&CK hypotheses and honeytoken scope. It deliberately excludes
the raw request body. Full raw capture remains disabled unless TRAP_CAPTURE=1; captured traffic
may contain personal data and secrets, so leave it off unless there is a documented need, access
control and deletion policy.

Set TRAP_SENSOR_ID to a stable identifier (1–80 letters, digits, dot, underscore or hyphen) for
each sensor. The same value is attached to normalized events and used by federation.

## Panels of the dashboard

- Investigation timeline: the recent events by session. Each session has a button to open an incident with
  its event IDs as evidence.
- Incidents: open them, move them from open through investigating and contained to resolved, and record
  notes and decisions. They are records only: nothing is blocked or contained from the dashboard.
- Cross-sensor investigations and response plans need a federation collector, which is what sees one
  visitor on several sensors. They show when its event log is on the same machine
  (`data/federation/events/events.jsonl`, or TRAP_CORRELATED_EVENTS) and are hidden otherwise.

## Honeytokens and AI Lab

Issue and inspect synthetic honeytokens using the deployment secret in data/secret:

~~~bash
npm run honeytoken -- issue gitlab
npm run honeytoken -- inspect ht_gitlab_...
~~~

The token is synthetic and must never be reused as a real password or API credential.

Evaluate a labelled JSONL session corpus:

~~~bash
npm run ai-lab -- data/labelled-events.jsonl
~~~

Replay a telemetry JSON array:

~~~bash
node scripts/replay.js data/sample-events.json
~~~

The AI Lab groups JSONL events by `sid`, classifies each session and reports labelled-corpus
metrics: accuracy, coverage, macro precision/recall/F1, per-class support, a confusion matrix,
Brier score and ten-bin expected calibration error (ECE). The report schema is
`trapman.ai-lab/v3`. Events with an `expected` string label contribute to evaluation;
unlabelled sessions remain in the report but are excluded from classification and calibration
scores. A session containing conflicting non-empty `expected` labels is rejected rather than
silently choosing one. Reports are sorted by session ID for stable output. Calibration metrics
are diagnostics on the supplied corpus; they do not calibrate the heuristic classifier.
Malformed JSON fails with a line number and inputs are capped at 64 MiB. This is a reproducible
classifier evaluation harness, not a full autonomous-agent orchestration platform, agent sandbox
or red-team benchmark suite. Use a separate disposable test network and synthetic targets for
agent experiments.

## Federation

The federation Compose profile starts the HMAC collector and a sidecar that forwards local
events in signed batches:

~~~bash
export TRAP_SENSOR_ID='madrid-edge-01'
export TRAP_FEDERATION_SECRET="$(openssl rand -hex 32)"
export TRAP_FEDERATION_CORRELATION_SECRET="$(openssl rand -hex 32)"
docker compose --profile federation up --build
~~~

The default target is the Compose collector at
http://federation-collector:9192/v1/batches. `npm run correlations -- data/federation/events/events.jsonl` on the collector lists the
addresses that several sensors saw. The collector persists replay identifiers under
data/federation/replay.json (seven-minute replay retention, covering five-minute batch age plus future clock skew) and correlation state under
data/federation/correlation.json. The federated event spool is written to data/federation/events/events.jsonl, with a default 30-day retention and 256 MiB byte cap. Configure TRAP_COLLECTOR_EVENT_RETENTION_DAYS and TRAP_COLLECTOR_EVENT_MAX_MB.

For a remote collector, set TRAP_FEDERATION_URL to an HTTPS endpoint fronted by a separately
managed reverse proxy that enforces TLS and, preferably, mutual TLS. The collector itself is HTTP
and does not terminate TLS. The sender receives outbound access only through the opt-in
federation-egress network. Do not publish port 9192 publicly.

On the collector host, the proxy needs a port to reach: the internal network of compose.yml has
none, so add compose.collector.yml, which publishes the collector on 127.0.0.1:9192 only.

~~~bash
docker compose -f compose.yml -f compose.collector.yml --profile federation up --build federation-collector
~~~

Forwarders (federation and SIEM) remember the last event sent, so a full event file that drops its
oldest records does not send the rest again. An unreadable line is skipped with a message. If a
reply is lost after the collector stored a batch, that batch is sent once more: drop repeats by
event `id`.

Federation and correlation keys must contain at least 32 bytes of entropy. For independent sensor keys, configure the collector with TRAP_FEDERATION_KEYS_JSON, for example
{"madrid-edge-01":"<key-A>","santander-edge-02":"<key-B>"}. Each sender receives its own
TRAP_FEDERATION_SECRET and matching TRAP_SENSOR_ID. Set
TRAP_FEDERATION_CORRELATION_SECRET on the collector to a separate, stable secret shared by
that collector’s correlation domain. The collector fails closed if persistent replay or
correlation state exists but cannot be parsed; repair/restore that state before restarting.

Correlation stores keyed HMAC fingerprints of source IP addresses, not the raw addresses. A
correlation ID is pseudonymous data, not anonymous data; protect the correlation file and define
retention/access controls accordingly.

## SIEM and SOAR outputs

The optional siem profile sends sanitized normalized events from a separate container. Set the
full ingestion URL and format-specific credentials. Public endpoints must use HTTPS; HTTP is
allowed only on loopback.

~~~bash
export TRAP_SIEM_URL='https://collector.example/ingest'
export TRAP_SIEM_FORMAT='ecs'
export TRAP_SIEM_TOKEN='replace-with-a-real-token'
docker compose --profile siem up --build siem-forwarder
~~~

Supported TRAP_SIEM_FORMAT values:

| Format | Destination URL / behavior | Authentication |
|---|---|---|
| ecs | Generic HTTP endpoint; one ECS event per request | Bearer token optional |
| cef | Generic HTTP endpoint; one CEF event per request | Bearer token optional |
| elastic-bulk | Elasticsearch/OpenSearch /_bulk endpoint | ApiKey header; set TRAP_ELASTIC_INDEX if needed |
| splunk-hec | Splunk HEC /services/collector/event endpoint | Splunk authorization token |
| sentinel-dcr | Full Azure Monitor Logs Ingestion DCR stream URL | Azure OAuth or bearer token |
| thehive-alert | TheHive alert-create API endpoint | Bearer API key |
| misp-event | MISP /events/add API endpoint | MISP API key in Authorization |
| wazuh-jsonl | Local JSONL file in the wazuh-output volume | No network credential |

Elasticsearch/OpenSearch example:

~~~bash
export TRAP_SIEM_FORMAT='elastic-bulk'
export TRAP_SIEM_URL='https://elasticsearch.example:9200/_bulk'
export TRAP_SIEM_TOKEN='<base64-encoded-api-key>'
export TRAP_ELASTIC_INDEX='trapman-events'
~~~

Splunk HEC example:

~~~bash
export TRAP_SIEM_FORMAT='splunk-hec'
export TRAP_SIEM_URL='https://splunk.example:8088/services/collector/event'
export TRAP_SIEM_TOKEN='<hec-token>'
~~~

Microsoft Sentinel DCR uses a DCE ingestion endpoint, immutable DCR ID and stream name in the URL.
The sentinel-dcr output sends an array of ECS-shaped JSON records; configure the DCR stream
schema to match those fields. For unattended operation, supply OAuth client credentials so the
forwarder refreshes access tokens automatically:

~~~bash
export TRAP_SIEM_FORMAT='sentinel-dcr'
export TRAP_SIEM_URL='https://<dce>.ingest.monitor.azure.com/dataCollectionRules/<immutable-id>/streams/<stream>?api-version=2023-01-01'
export TRAP_AZURE_TENANT_ID='<tenant-id>'
export TRAP_AZURE_CLIENT_ID='<application-id>'
export TRAP_AZURE_CLIENT_SECRET='<client-secret>'
~~~

A supplied TRAP_SIEM_TOKEN may be used instead, but the operator is responsible for replacing
it before expiry. The OAuth application needs the appropriate data-collection rule permissions.

For TheHive and MISP, set TRAP_SIEM_URL to the exact API endpoint path for your deployment.
MISP attributes are deliberately created with to_ids=false: a honeypot observation alone is
not proof that an address is malicious. Review and promote indicators in your threat-intelligence
process rather than automatically treating them as blocklists.

Wazuh file output:

~~~bash
docker compose --profile wazuh up --build wazuh-jsonl-forwarder
docker volume ls --filter name=wazuh-output
docker volume inspect <compose-project>_wazuh-output
~~~

Mount the named volume read-only into the Wazuh agent at /var/log/trapman, then add a JSON
localfile entry to the agent configuration:

~~~xml
<localfile>
  <location>/var/log/trapman/trapman.json</location>
  <log_format>json</log_format>
</localfile>
~~~

Wazuh JSONL output is bounded by TRAP_WAZUH_MAX_MB (default 64 MiB) and retains the newest complete records. The Wazuh profile creates a JSONL file source; it does not install or configure a Wazuh agent.
The agent must have a decoder/rule appropriate to the fields you want to alert on.

The forwarders use bounded batches, durable cursors and at-least-once delivery. If a collector
accepts a request but the connection fails before the response reaches the forwarder, duplicate
delivery is possible. Use event IDs for downstream de-duplication where supported.

## STIX 2.1 and TAXII 2.1

Export STIX 2.1 indicators from the event JSONL:

~~~bash
npm run stix-export -- data/events-v1/events.jsonl data/trapman-stix.json
~~~

By default, the exporter includes only public IP addresses and excludes private, loopback,
carrier-grade NAT, link-local, multicast, documentation and selected special-use ranges.
Indicators use the STIX anomalous-activity type with modest confidence and a description that
explicitly disclaims attribution. They are observations for analyst review, not verified
malicious infrastructure. An indicator keeps its id from one export to the next, stops being valid
30 days after the address was last seen, and names the ATT&CK techniques observed.

Push a STIX envelope to a TAXII 2.1 collection:

~~~bash
export TRAP_TAXII_COLLECTION_URL='https://taxii.example/api1/collections/<collection-id>/objects/'
export TRAP_TAXII_TOKEN='<collection-writer-token>'
export TRAP_TAXII_AUTH_SCHEME='Bearer' # set to Basic or none if your TAXII server requires it
npm run taxii-push -- data/events-v1/events.jsonl
~~~

The client posts the TAXII 2.1 envelope, then polls the returned status resource while it is
pending and reports per-object failures. HTTPS is required except for loopback development
servers. The authentication scheme is deployment-specific.

## Blocklist

The automated part of the response is a list, and nothing here applies it:

~~~bash
npm run blocklist -- data/events-v1/events.jsonl blocklist.txt
docker compose --profile blocklist up --build   # keeps /output/blocklist.txt current
~~~

An address gets on the list when it used a planted credential (a honeytoken of yours, or a token
found in the maze other than the guest token of the public API), or when `TRAP_BLOCKLIST_MIN_ATTACKS`
(3) of its requests carried an attack that the maze recognised, within `TRAP_BLOCKLIST_DAYS` (7).
It leaves by itself after that time. Private and reserved ranges and the DNS decoy (UDP, forgeable)
never count. Put your own monitoring, partners and scanners in `TRAP_BLOCKLIST_ALLOW` (addresses or
CIDR ranges). The reasons are in `blocklist.txt.reasons.json`.

Read that file before a firewall takes the list on its own. One address can be many people (NAT,
VPN, Tor), and on a federation collector a sensor that was taken over can report any address.

## Security and operating limits

- Keep the dashboard and collector private; use VPN/SSH tunnels or a separately managed reverse
  proxy with strong authentication for operator access.
- Keep the honeypot on a dedicated VM/network segment. Apply upstream egress-deny rules even
  though the default container network is internal.
- Store secrets outside source control. Rotate the federation, honeytoken and SIEM credentials.
  Use Docker secrets or an external secret manager in production rather than plain environment
  variables where possible.
- Treat IP addresses, user agents, correlation IDs and any optional raw captures as potentially
  personal data under applicable law. Define lawful basis, retention, access and deletion before
  collecting or exporting them.
- Build and vulnerability workflows are a continuous check, not a penetration test or security
  certification. Review image/dependency findings and run the deployment on the target host
  before enabling public listeners.

## Known limitations

- These protocol decoys are deliberately narrow. There is no full protocol interoperability,
  SSH/SFTP session, actual SQL, mail relay, SNMP, MongoDB, OPC UA or industrial device simulation.
- The ATT&CK mapper is heuristic and only covers a starter set of techniques; it may over- or
  under-classify behavior. It never attributes an actor.
- The AI Lab is an offline replay/classification starter, not a full agent orchestration suite.
- Federation uses HMAC plus durable replay state; TLS/mTLS is provided by an external reverse
  proxy, not by the Node collector. A remote fleet requires secure key distribution and rotation.
- The SIEM outputs use destination-specific payload formats but still need endpoint/version/schema
  configuration and integration tests against the operator’s actual tenant.
- Wazuh integration is a JSONL file source. It does not install agent decoders or alerting rules.
- Fuzzing at scale, external penetration testing, formal threat modelling, and production
  acceptance testing remain deployment-level tasks.

Classifier cadence analysis uses valid event timestamps sorted by event time rather than ingestion order, so delayed or reordered telemetry does not manufacture an automation burst. Malformed session rows are ignored by the classifier, and missing or invalid timestamps do not contribute cadence evidence. This improves resilience but does not make cadence a reliable identity signal; operators should retain the heuristic caveat and evaluate against representative labelled data.

### Explainable session-sequence findings

Each session classification now includes a separate `behavior` object with a bounded 0–100 heuristic score, structured findings, evidence counts and plain-language explanations. The initial rules identify repeated authentication-path requests, distinct administrative/diagnostic path enumeration, multiple sensitive-resource path probes, rapid path sweeps and honeypot fingerprinting (unusual methods, made-up paths, well-known scanner probes). Finding names are kept in the event (`activity.findings`) and in the investigation timeline. They use normalized request paths and valid timestamps only; they do not inspect request bodies or infer successful authentication, valid credentials, compromise or actor identity. Thresholds are deliberately conservative and should be tuned against a representative labelled corpus before operational alerting. Findings are supplementary evidence and do not change the legacy visitor `kind` or confidence thresholds.
