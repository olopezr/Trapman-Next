import { randomBytes } from 'node:crypto';
import { mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { BlockList, isIP } from 'node:net';
import { PROFILES } from './profiles.js';
import { LANGUAGES } from './languages.js';

// Addresses and networks, in any spelling. One that cannot be read is refused: left out
// silently, your own scanner would count as a visitor.
function allowed(text) {
  const list = new BlockList(), type = (ip) => (isIP(ip) === 6 ? 'ipv6' : 'ipv4');
  for (const entry of text.split(',').map((s) => s.trim()).filter(Boolean)) {
    const m = /^([^/]+)(?:\/(\d{1,3}))?$/.exec(entry), v = m && isIP(m[1]);
    if (!v || Number(m[2] ?? 0) > (v === 6 ? 128 : 32)) throw new Error(`TRAP_ALLOW: ${entry} is not an IP address or network`);
    if (m[2] === undefined) list.addAddress(m[1], type(m[1])); else list.addSubnet(m[1], Number(m[2]), type(m[1]));
  }
  return { has: (ip) => !!isIP(ip) && list.check(ip, type(ip)) };
}

function number(env, key, def, min, max, whole = false) {
  if (env[key] === undefined || env[key] === '') return def;
  const n = Number(env[key]);
  if (!Number.isFinite(n) || n < min || n > max || (whole && !Number.isInteger(n))) throw new Error(`${key} must be a ${whole ? 'whole ' : ''}number from ${min} to ${max}`);
  return n;
}

// "true" used to count as off without a word. It is refused and not taken for a 1, as
// that would turn a running maze into another one.
const SWITCHES = ['TRAP_TRUST_PROXY', 'TRAP_CAPTURE', 'TRAP_ADAPT', 'TRAP_COMPACT', 'TRAP_FIREWALL', 'TRAP_MCP'];

export function loadConfig(env = process.env) {
  for (const key of SWITCHES) if (!/^(1|0|false|no|off)?$/i.test(env[key] ?? '')) throw new Error(`${key} must be 1, or empty for off`);
  const dataDir = env.TRAP_DATA_DIR || 'data';
  const port = number(env, 'TRAP_PORT', 8088, 0, 65535, true);
  const sensorId = env.TRAP_SENSOR_ID || 'local';
  if (!/^[a-zA-Z0-9._-]{1,80}$/.test(sensorId)) throw new Error('TRAP_SENSOR_ID must use 1-80 letters, digits, dot, underscore or hyphen');
  const domain = (env.TRAP_DOMAIN || 'tarnwick.localhost').toLowerCase();
  // A label is 1 to 63 characters and may not start or end with a hyphen, and
  // the whole name fits in 253: the base of every host in the maze must be a
  // name a resolver will take, or the mistake surfaces as dead hosts instead.
  const labels = domain.split('.');
  if (domain.length > 253 || labels.length < 2 || labels.some((l) => !/^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$/.test(l))) throw new Error('TRAP_DOMAIN must be a domain name');
  const scheme = env.TRAP_SCHEME || 'http';
  if (!['http', 'https'].includes(scheme)) throw new Error('TRAP_SCHEME must be http or https');
  const epoch = env.TRAP_EPOCH || '2026-12-20';
  // Date.parse rolls a day that does not exist into the next month, so the day
  // is checked against the calendar: 2026-02-30 is refused, not moved to March.
  const day = /^(\d{4})-(\d{2})-(\d{2})$/.exec(epoch), at = day && new Date(Date.UTC(+day[1], +day[2] - 1, +day[3]));
  if (!at || at.getUTCFullYear() !== +day[1] || at.getUTCMonth() !== +day[2] - 1 || at.getUTCDate() !== +day[3]) throw new Error('TRAP_EPOCH must be a real day, written like 2026-12-20');
  const company = env.TRAP_COMPANY || 'Tarnwick Freight', tokenPrefix = env.TRAP_TOKEN_PREFIX || 'twk';
  if (company.length > 60) throw new Error('TRAP_COMPANY must have at most 60 characters');
  if (!/^[a-z]{2,8}$/.test(tokenPrefix) || ['shr', 'ctk'].includes(tokenPrefix)) throw new Error('TRAP_TOKEN_PREFIX must be 2 to 8 lower-case letters, not shr or ctk');
  const profile = env.TRAP_PROFILE || 'freight', portal = env.TRAP_PORTAL || '';
  if (!Object.hasOwn(PROFILES, profile)) throw new Error(`TRAP_PROFILE must be one of ${Object.keys(PROFILES).join(', ')}`);
  if (portal && !['app', 'portal', 'my', 'dashboard', 'www'].includes(portal)) throw new Error('TRAP_PORTAL must be app, portal, my, dashboard or www');
  const languages = [...new Set((env.TRAP_LANGUAGE || '').toLowerCase().split(',').map((s) => s.trim()).filter(Boolean))];
  if (languages.some((l) => !Object.hasOwn(LANGUAGES, l))) throw new Error(`TRAP_LANGUAGE must be empty or a list of ${Object.keys(LANGUAGES).join(', ')}`);
  if (languages.length && env.TRAP_COMPACT !== '1') throw new Error('TRAP_LANGUAGE needs TRAP_COMPACT=1');
  return {
    company, tokenPrefix, profile, portal, languages, sensorId,
    dataDir, port, domain, scheme, epoch,
    host: env.TRAP_HOST || '127.0.0.1',
    publicPort: number(env, 'TRAP_PUBLIC_PORT', port, 0, 65535, true),
    dashHost: env.DASH_HOST || '127.0.0.1', dashPort: number(env, 'DASH_PORT', 9091, 0, 65535, true),
    trustProxy: env.TRAP_TRUST_PROXY === '1',
    allow: allowed(env.TRAP_ALLOW || ''),
    rate: number(env, 'TRAP_RATE', 25, 0.1, 10000), burst: number(env, 'TRAP_BURST', 80, 1, 100000),
    maxActive: number(env, 'TRAP_MAX_ACTIVE', 300, 1, 10000, true), delayMs: number(env, 'TRAP_DELAY_MS', 250, 0, 5000),
    maxLogBytes: number(env, 'TRAP_MAX_LOG_MB', 200, 1, 10000) * 1024 * 1024,
    // The log of a federation collector on this machine, for the panels that need several sensors.
    correlatedEvents: env.TRAP_CORRELATED_EVENTS || join(dataDir, 'federation', 'events', 'events.jsonl'),
    eventMaxBytes: number(env, 'TRAP_EVENT_MAX_MB', 64, 1, 4096) * 1024 * 1024,
    eventRetentionDays: number(env, 'TRAP_EVENT_RETENTION_DAYS', 30, 1, 3650, true),
    // Off by default: the full record holds personal data of whoever sends it.
    capture: env.TRAP_CAPTURE === '1', maxCaptureBytes: number(env, 'TRAP_MAX_CAPTURE_MB', 2000, 1, 100000) * 1024 * 1024,
    adapt: env.TRAP_ADAPT === '1', compact: env.TRAP_COMPACT === '1', firewall: env.TRAP_FIREWALL === '1', mcp: env.TRAP_MCP === '1',
    decoyLog: env.TRAP_DECOY_LOG || '',
    asnFile: env.TRAP_ASN_FILE || join(dataDir, 'ip2asn-combined.tsv.gz'),
    secret: env.TRAP_SECRET || null,
  };
}

// The secret defines the maze: with another one every host and token changes.
export function loadSecret(cfg) {
  if (cfg.secret) return cfg.secret;
  mkdirSync(cfg.dataDir, { recursive: true });
  const file = join(cfg.dataDir, 'secret');
  try { writeFileSync(file, randomBytes(32).toString('hex'), { flag: 'wx', mode: 0o600 }); } catch (e) { if (e.code !== 'EEXIST') throw e; }
  const secret = readFileSync(file, 'utf8').trim();
  if (secret.length < 32) throw new Error(`${file} is empty or too short`);
  return secret;
}
