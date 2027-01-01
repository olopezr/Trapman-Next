import { randomUUID } from 'node:crypto';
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
    if (a === 192 && (b === 168 || (b === 0 && (c === 0 || c === 2)) || (b === 88 && c === 99))) return false;
    if (a === 198 && (b === 18 || b === 19 || (b === 51 && c === 100))) return false;
    if (a === 203 && b === 0 && c === 113) return false;
    return true;
  }
  if (version === 6) {
    const ip = value.toLowerCase();
    if (ip === '::' || ip === '::1' || ip.startsWith('fc') || ip.startsWith('fd') || ip.startsWith('fe8') || ip.startsWith('fe9') || ip.startsWith('fea') || ip.startsWith('feb') || ip.startsWith('ff')) return false;
    const parts = ip.split(':');\n    const first = Number.parseInt(parts[0] || '0', 16);\n    const second = Number.parseInt(parts[1] || '0', 16);\n    if (!Number.isInteger(first) || first < 0x2000 || first > 0x3fff) return false;\n    if (first === 0x2001 && (second <= 0x01ff || second === 0x0db8)) return false;\n    if (first === 0x2002 || first === 0x3fff) return false;
    return true;
  }
  return false;
}

export function buildStixBundle(events, { now = Date.now(), includePrivate = false } = {}) {
  const timestamp = new Date(now).toISOString();
  const identityId = 'identity--' + randomUUID();
  const identity = {
    type: 'identity', spec_version: '2.1', id: identityId,
    created: timestamp, modified: timestamp,
    name: 'Trapman Next', identity_class: 'system'
  };
  const observations = new Map();
  for (const event of Array.isArray(events) ? events : []) {
    const ip = String(event?.source?.ip || '');
    if (isIP(ip) === 0 || (!includePrivate && !publicAddress(ip))) continue;
    const occurred = Date.parse(event.occurred_at || '') || now;
    const item = observations.get(ip) || { first: occurred, last: occurred, count: 0 };
    item.first = Math.min(item.first, occurred);
    item.last = Math.max(item.last, occurred);
    item.count++;
    observations.set(ip, item);
  }
  const indicators = [...observations].map(([ip, item]) => {
    const family = isIP(ip) === 6 ? 'ipv6-addr' : 'ipv4-addr';
    const created = new Date(item.first).toISOString();
    return {
      type: 'indicator', spec_version: '2.1', id: 'indicator--' + randomUUID(),
      created, modified: new Date(item.last).toISOString(),
      name: 'Source address observed by Trapman Next',
      description: 'Observed contacting a defensive low-interaction honeypot. This observation is not proof of malicious ownership or attribution.',
      indicator_types: ['suspicious-activity'],
      pattern: "[" + family + ":value = '" + ip + "']",
      pattern_type: 'stix', pattern_version: '2.1',
      valid_from: created, created_by_ref: identityId,
      confidence: 35, labels: ['honeypot-observed', 'trapman-next'],
      x_trapman_observation_count: item.count
    };
  });
  return { type: 'bundle', id: 'bundle--' + randomUUID(), objects: [identity, ...indicators] };
}

export { publicAddress };
