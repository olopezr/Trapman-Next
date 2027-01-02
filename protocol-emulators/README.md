# Protocol decoy sidecar

A *low-interaction* simulator, not a production protocol server. Each decoy behaves like an ordinary server that
lets nobody in. Nothing is authenticated, executed, relayed or stored; passwords are read and dropped.

| Listener | Behaviour | Deliberately absent |
|---|---|---|
| TCP/2222 | SSH banner and the algorithm list (KEXINIT) of a stock OpenSSH, then close | Key exchange, authentication, shell, forwarding |
| TCP/2525 | SMTP session; relay and DATA refused | AUTH, delivery, relay |
| TCP/1143 | IMAP session; every login fails | Mailboxes, messages |
| TCP/13306 | MySQL greeting with a fresh salt, then "access denied" | SQL parser, database |
| TCP/1502 | Modbus/TCP exception responses | Register reads/writes, device control |
| TCP/25432 | PostgreSQL: no TLS, asks for a password, refuses it | SQL parser, database |
| TCP/26379 | Redis that requires a password nobody has | Data, scripting, modules, replication |
| UDP/5353 | REFUSED, never larger than the query; replies are ignored | Recursion, zone data, forwarding |

`DECOY_HOSTNAME` is the name SMTP calls itself (default `mail.tarnwick.internal`). Set it to match the company
you present; the IMAP greeting names no host.

## Log

One JSON line per TCP connection goes to standard output (`trapman.decoy/v1`): time, service, source address,
command names from a fixed list, and signals a visitor who is testing the server tends to leave: `no_input`
(banner grab), `http_on_other_port`, `tls_on_plain_port`, `wrong_protocol`, `unknown_command`. They are leads, not
proof. Arguments, user names and passwords are not logged. The source address is personal data: the Compose file
caps the log size; define retention for wherever you ship it. DNS queries are not logged.

With `DECOY_LOG` set, the same lines also go to that file (set aside as `.1` at 5 MiB). The web side reads it
when `TRAP_DECOY_LOG` names it, and turns each line into an event: the dashboard's session view, the SIEM outputs
and STIX export then cover the decoys too. It takes at most 60 connections a minute from one address; five
sign-ins within ten minutes count as brute force. Compose sets both through the `decoy-log` volume.

## Limits

A session ends after 20 seconds or 20 commands. One source holds at most 4 connections of a port and a port 14;
past that, an older one is closed to make room (the source's own, or the oldest of whoever holds the most), so a
new visitor is not turned away. A determined fingerprinting tool can still tell: SSH stops before the key exchange, and no protocol goes
further than its refusal.

Build and run with the root Compose file. Host ports are published on loopback only.
The sidecar has no outbound network access, no mounted host filesystem and no
capabilities. It should remain on a dedicated deception segment when deployed.

The service binds all interfaces *inside its container* so the Compose network can reach
it. Do not publish the ports on a public interface without an upstream firewall and
explicit threat-model review.
