# Protocol decoy sidecar

This is intentionally a *low-interaction* simulator, not a production protocol server.

| Listener | Behavior | Deliberately absent |
|---|---|---|
| TCP/2222 | SSH identification banner, then close | Key exchange, authentication, shell, forwarding |
| TCP/2525 | SMTP greeting; one EHLO/HELO, QUIT or generic error | AUTH, DATA, delivery, relay |
| TCP/1143 | IMAP greeting, CAPABILITY and LOGOUT | LOGIN, AUTH, mailbox, message access |
| TCP/13306 | MySQL protocol-10 handshake banner, then close | Authentication, SQL parser, database |
| TCP/1502 | Modbus/TCP exception-only responses | Register reads/writes, device control |
| TCP/25432 | PostgreSQL startup packet receives a synthetic ErrorResponse | Authentication, SQL parser, database |
| TCP/26379 | RESP-like PING and INFO responses | SET/GET, scripting, modules, replication |
| UDP/5353 | NXDOMAIN response | Recursive lookup, zone data, forwarding |

Build and run with the root Compose file. Host ports are published on loopback only.
The sidecar has no outbound network access, no mounted host filesystem and no
capabilities. It should remain on a dedicated deception segment when deployed.

The service binds all interfaces *inside its container* so the Compose network can reach
it. Do not publish the ports on a public interface without an upstream firewall and
explicit threat-model review.


All TCP listeners use fixed worker pools and bounded queues. SMTP, IMAP and MySQL do not authenticate; PostgreSQL does not accept SQL; Redis only answers PING/INFO; Modbus returns exception responses for every function, including writes. No service is a proxy or a real backend. Ports are published on host loopback by the Compose example and should only be exposed through an isolated sensor firewall.
