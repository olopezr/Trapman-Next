# SIEM event formats

The SIEM adapters are pure formatters. They do not open sockets or transmit telemetry.
Use a separately deployed collector/forwarder in a network segment with explicit egress
rules to send sanitized events to Wazuh, Elastic/OpenSearch or Microsoft Sentinel.
Never grant the honeypot runtime arbitrary Internet egress for telemetry delivery.

- `toEcs(event)` maps the versioned event envelope to an ECS-shaped document.
- `toCef(event)` maps it to a CEF line for syslog-capable collectors.

Both carry the visitor kind, findings, honeytoken scope and a severity from 0 to 10
(8 a planted credential that was used, a token of the maze or a honeytoken of yours, 6 an exploit attempt, 5 credential hunting or guessing, a blocked request
or an agent, 3 anything else). Each event lists the ATT&CK techniques of its own request; the session view
adds them up. `npm run attack-layer -- data/events-v1/events.jsonl layer.json` writes an ATT&CK Navigator
layer with the number of sessions behind each technique.

`scripts/siem-forwarder.js` sends events of `TRAP_SIEM_MIN_SEVERITY` and above (by default 5 for
TheHive and MISP, which open an alert for each one, and 0 for the rest). An event that the receiver
refuses for good (HTTP 400, 413 or 422) is set aside, with the reason, in `<cursor>.rejected.jsonl`
and the next one goes. After 20 refusals in a row it waits instead, as the settings are likely wrong.

Do not forward raw request bodies, authorization headers, cookies, or full capture files.
