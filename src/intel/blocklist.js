import { BlockList, isIP } from 'node:net';
import { evidenceOf, publicAddress } from './stix.js';

// Addresses that a firewall may reasonably turn away, and why. A visit alone is not enough: it
// takes a planted credential that was used, or several attacks recognised in the requests.
// An address leaves the list by itself when it has been quiet for `days`.
export function allowList(text) {
  const list = new BlockList();
  for (const entry of String(text || '').split(/[\s,]+/).filter(Boolean)) {
    const [address, prefix, extra] = entry.split('/');
    const family = isIP(address);
    const bits = prefix === undefined ? (family === 6 ? 128 : 32) : Number(prefix);
    if (!family || extra !== undefined || prefix === '' || !Number.isInteger(bits) || bits < 0 || bits > (family === 6 ? 128 : 32)) {
      throw new Error('not an address or CIDR range: ' + entry);
    }
    list.addSubnet(address, bits, family === 6 ? 'ipv6' : 'ipv4');
  }
  return list;
}

export function buildBlocklist(events, { now = Date.now(), days = 7, minAttacks = 3, allow = '', maxEntries = 1000, includePrivate = false } = {}) {
  if (!(days > 0) || !Number.isInteger(minAttacks) || minAttacks < 1) throw new RangeError('days and minAttacks must be positive');
  const allowed = allow instanceof BlockList ? allow : allowList(allow);
  const since = now - days * 86_400_000;
  const addresses = new Map();
  for (const event of events) {
    const seen = evidenceOf(event);
    const at = Date.parse(event?.occurred_at || '');
    if (!seen || !(seen.honeytoken || seen.attack) || !(at >= since) || !isIP(seen.ip)) continue;
    if ((!includePrivate && !publicAddress(seen.ip)) || allowed.check(seen.ip, isIP(seen.ip) === 6 ? 'ipv6' : 'ipv4')) continue;
    const item = addresses.get(seen.ip) || { ip: seen.ip, honeytoken: 0, attacks: 0, last: at };
    item.honeytoken += seen.honeytoken ? 1 : 0;
    item.attacks += seen.attack ? 1 : 0;
    item.last = Math.max(item.last, at);
    addresses.set(seen.ip, item);
  }
  return [...addresses.values()]
    .filter((item) => item.honeytoken > 0 || item.attacks >= minAttacks)
    .sort((a, b) => b.last - a.last || a.ip.localeCompare(b.ip))
    .slice(0, maxEntries)
    .map(({ ip, honeytoken, attacks, last }) => ({ ip, honeytoken_uses: honeytoken, attack_requests: attacks, last_seen: new Date(last).toISOString() }));
}
