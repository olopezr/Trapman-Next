# SIEM event formats

The SIEM adapters are pure formatters. They do not open sockets or transmit telemetry.
Use a separately deployed collector/forwarder in a network segment with explicit egress
rules to send sanitized events to Wazuh, Elastic/OpenSearch or Microsoft Sentinel.
Never grant the honeypot runtime arbitrary Internet egress for telemetry delivery.

- `toEcs(event)` maps the versioned event envelope to an ECS-shaped document.
- `toCef(event)` maps it to a CEF line for syslog-capable collectors.

Do not forward raw request bodies, authorization headers, cookies, or full capture files.
