import { createHash, randomUUID } from 'node:crypto';
import { isIP } from 'node:net';

function publicAddress(value) {
  const version = isIP(value);
  if (version === 4) {
    const octets = value.split('.').map(Number);
    const [a, b, c] = octets;
    if (a === 0 || a === 10 || a === 127 || a >= 224) return false;
    if (a === 100 && b >= 64 && b <= 127) return false;
    if (a === 169 && b === 254) return false;
    if (a === 172 && b >= 16 && b <= 31) return false;
    if (a === 192 && (b === 168 || b === 0 || (b === 88 && c === 99))) return false;
    if (a === 198 && (b === 18 || b === 19 || (b === 51 && c === 100))) return false;
    if (a === 203 && b === 0 && c === 113) return false;
    return true;
  }
  if (version === 6) {
    const ip = value.toLowerCase();
    if (ip === '::' || ip === '::1' || ip.startsWith('fc') || ip.startsWith('fd') || ip.startsWith('fe8') || ip.startsWith('fe9') || ip.startsWith('fea') || ip.startsWith('feb') || ip.startsWith('ff')) return false;
    const parts = ip.split(':');
    const first = Number.parseInt(parts[0] || '0', 16);
    const second = Number.parseInt(parts[1] || '0', 16);
    if (!Number.isInteger(first) || first < 0x2000 || first > 0x3fff) return false;
    if (first === 0x2001 && (second <= 0x01ff || second === 0x0db8)) return false;
    if (first === 0x2002 || first === 0x3fff) return false;
    return true;
  }
  return false;
}

// A listener on an IPv6 socket reports an IPv4 peer as ::ffff:a.b.c.d.
const addressOf = (event) => String(event?.source?.ip || '').replace(/^::ffff:(?=\d+\.\d+\.\d+\.\d+$)/i, '');

// What one event proves about its address. Null: the address can be forged (the DNS decoy
// answers over UDP), so it must not end up in a list about somebody.
export function evidenceOf(event) {
  if (event?.activity?.decoy?.service === 'dns') return null;
  const techniques = (Array.isArray(event?.activity?.techniques) ? event.activity.techniques : []).filter((t) => /^T\d{4}(?:\.\d{3})?$/.test(String(t?.id)));
  return {
    ip: addressOf(event),
    // A planted credential: a honeytoken of the operator, or a token found in the maze.
    honeytoken: !!(event?.activity?.honeytoken_scope || event?.activity?.planted_token),
    // Recognised in the request itself, not guessed from a path.
    attack: techniques.some((t) => (t.id === 'T1190' && t.confidence >= 0.75) || t.id === 'T1110'),
    techniques: techniques.map((t) => t.id)
  };
}

// The same observation gets the same id, so that a second export is not a second indicator.
function stableId(type, name) {
  const h = createHash('sha256').update('trapman-next:' + type + ':' + name).digest('hex');
  const variant = ((parseInt(h[16], 16) & 3) | 8).toString(16);
  return `${type}--${h.slice(0, 8)}-${h.slice(8, 12)}-5${h.slice(13, 16)}-${variant}${h.slice(17, 20)}-${h.slice(20, 32)}`;
}

const VALID_MS = 30 * 86_400_000;

export function buildStixBundle(events, { now = Date.now(), includePrivate = false } = {}) {
  // An object that keeps its id must keep its content: the identity never changes.
  const since = '2026-01-01T00:00:00.000Z';
  const identityId = stableId('identity', 'sensor');
  const identity = {
    type: 'identity', spec_version: '2.1', id: identityId,
    created: since, modified: since,
    name: 'Trapman Next', identity_class: 'system'
  };
  const observations = new Map();
  for (const event of Array.isArray(events) ? events : []) {
    const seen = evidenceOf(event);
    if (!seen || isIP(seen.ip) === 0 || (!includePrivate && !publicAddress(seen.ip))) continue;
    const occurred = Date.parse(event.occurred_at || '') || now;
    const item = observations.get(seen.ip) || { first: occurred, last: occurred, count: 0, honeytoken: false, attack: false, techniques: new Set() };
    item.first = Math.min(item.first, occurred);
    item.last = Math.max(item.last, occurred);
    item.count++;
    item.honeytoken ||= seen.honeytoken;
    item.attack ||= seen.attack;
    for (const id of seen.techniques) item.techniques.add(id);
    observations.set(seen.ip, item);
  }
  const indicators = [...observations].map(([ip, item]) => {
    const family = isIP(ip) === 6 ? 'ipv6-addr' : 'ipv4-addr';
    const created = new Date(item.first).toISOString();
    return {
      type: 'indicator', spec_version: '2.1', id: stableId('indicator', ip + '|' + created),
      created, modified: new Date(item.last).toISOString(),
      name: 'Source address observed by Trapman Next',
      description: 'Observed contacting a defensive low-interaction honeypot. This observation is not proof of malicious ownership or attribution.',
      indicator_types: ['anomalous-activity'],
      pattern: "[" + family + ":value = '" + ip + "']",
      pattern_type: 'stix', pattern_version: '2.1',
      // Addresses change hands: an old observation stops counting.
      valid_from: created, valid_until: new Date(item.last + VALID_MS).toISOString(),
      created_by_ref: identityId,
      confidence: item.honeytoken ? 60 : item.attack ? 50 : 35, labels: ['honeypot-observed', 'trapman-next'],
      ...(item.techniques.size ? { external_references: [...item.techniques].sort().map((id) => ({ source_name: 'mitre-attack', external_id: id })) } : {}),
      x_trapman_observation_count: item.count
    };
  });
  return { type: 'bundle', id: 'bundle--' + randomUUID(), objects: [identity, ...indicators] };
}

export { publicAddress };
