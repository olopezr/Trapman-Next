// Brings the connections that the protocol decoys saw (their JSON lines, in a shared file) into
// the event spool, and so to the dashboard, the session view and the SIEM. The file is written by
// another container and is not trusted: only known names and real addresses get through.
import { open, stat } from 'node:fs/promises';
import { isIP } from 'node:net';
import { eventEnvelope } from '../events/envelope.js';
import { requestTechniques } from '../intel/attack-map.js';

const SERVICES = new Set(['ssh', 'smtp', 'imap', 'mysql', 'modbus', 'postgresql', 'redis']);
const SIGNALS = new Set(['no_input', 'http_on_other_port', 'tls_on_plain_port', 'wrong_protocol', 'unknown_command']);
// The commands that offer a password or ask to be let in.
const SIGN_IN = new Set(['AUTH', 'LOGIN', 'AUTHENTICATE', 'login', 'password']);
const COMMAND = /^[A-Za-z_]{1,20}$/;
const CHUNK = 256 * 1024, LINE = 4096, PER_MINUTE = 60, SOURCES = 5000, WINDOW = 10 * 60000, GUESSES = 5;

export function parseDecoyLine(line) {
  if (line.length > LINE) return null;
  let r;
  try { r = JSON.parse(line); } catch { return null; }
  if (r?.schema !== 'trapman.decoy/v1' || !SERVICES.has(r.service) || !isIP(String(r.source))) return null;
  if (!Number.isSafeInteger(r.ts) || r.ts < 0 || r.ts > 8.64e15 || !Number.isInteger(r.port) || r.port < 1 || r.port > 65535) return null;
  const known = (value, ok) => (Array.isArray(value) ? value.slice(0, 20).filter((v) => typeof v === 'string' && ok(v)) : []);
  return { ts: r.ts, service: r.service, port: r.port, source: r.source, commands: known(r.commands, (c) => COMMAND.test(c)), signals: known(r.signals, (s) => SIGNALS.has(s)) };
}

export class DecoyIngest {
  constructor({ file, push, sessionOf, allowed = new Set(), now = Date.now }) {
    Object.assign(this, { file, push, sessionOf, allowed, now });
    this.offset = null; this.inode = null; this.rest = ''; this.busy = null; this.timer = null;
    this.sources = new Map(); this.accepted = 0; this.rejected = 0; this.limited = 0;
  }

  // Only what comes after the start: older lines were read before, or were never wanted.
  async start(everyMs = 2000) {
    const found = await stat(this.file).catch(() => null);
    this.offset = found?.size ?? 0; this.inode = found?.ino ?? null;
    this.timer = setInterval(() => this.poll().catch((e) => console.error(`Decoy log not read: ${e.message}`)), everyMs).unref();
    return this;
  }

  poll() {
    this.busy ??= this.read().finally(() => { this.busy = null; });
    return this.busy;
  }

  async read() {
    const found = await stat(this.file).catch((e) => { if (e.code === 'ENOENT') return null; throw e; });
    if (!found?.isFile()) return;
    // A new file after rotation, or a cut one, is read from its start.
    if (found.ino !== this.inode || found.size < (this.offset ?? 0)) { this.offset = 0; this.rest = ''; this.inode = found.ino; }
    const length = Math.min(CHUNK, found.size - this.offset);
    if (length <= 0) return;
    const handle = await open(this.file, 'r');
    try {
      const { bytesRead, buffer } = await handle.read(Buffer.alloc(length), 0, length, this.offset);
      this.offset += bytesRead;
      const lines = (this.rest + buffer.toString('utf8', 0, bytesRead)).split('\n');
      this.rest = lines.pop().slice(0, LINE + 1);
      for (const line of lines) if (line) this.take(line);
    } finally { await handle.close(); }
  }

  take(line) {
    const record = parseDecoyLine(line);
    if (!record) { this.rejected++; return; }
    if (this.allowed.has(record.source)) return;
    // A scan must not push everything else out of the spool.
    const minute = Math.floor(this.now() / 60000);
    let source = this.sources.get(record.source);
    if (!source) {
      if (this.sources.size >= SOURCES) this.sources.delete(this.sources.keys().next().value);
      this.sources.set(record.source, source = { minute, count: 0, guesses: [] });
    }
    if (source.minute !== minute) Object.assign(source, { minute, count: 0 });
    if (++source.count > PER_MINUTE) { this.limited++; return; }

    const signIns = record.commands.filter((c) => SIGN_IN.has(c)).length;
    source.guesses = source.guesses.filter((t) => t > record.ts - WINDOW).concat(Array(signIns).fill(record.ts)).slice(-GUESSES);
    const guessing = signIns > 0 && source.guesses.length >= GUESSES;
    const path = `/${record.service}${record.commands.length ? `/${record.commands.join('+')}` : ''}`;
    const behavior = { findings: guessing ? [{ id: 'repeated-authentication-attempts' }] : [] };
    const techniques = [
      { id: 'T1595', name: 'Active Scanning', tactic: 'Reconnaissance', confidence: 0.5, evidence: 'connected to a decoy service' },
      ...requestTechniques({ path: guessing ? '/auth' : '' }, behavior).filter((t) => t.id === 'T1110')
    ];
    this.push(eventEnvelope({
      ts: record.ts, sid: this.sessionOf(record.source), ip: record.source, method: 'TCP', host: record.service, path, status: 0,
      intel_kind: 'protocol-probe', intel_confidence: 0.5, techniques,
      findings: [...behavior.findings.map((f) => f.id), ...record.signals.map((s) => `decoy:${s}`)],
      decoy: { service: record.service, port: record.port, commands: record.commands }
    }));
    this.accepted++;
  }

  async stop() {
    clearInterval(this.timer);
    await this.busy;
    await this.poll().catch(() => {});
  }
}
