// What a session has done so far that says who is behind it. Kept as running counts, because
// only the last few requests of a session are held in memory. Bounded, and fed with request
// metadata only.
import { THINK_MIN, THINK_MAX, toolOf } from '../diagnosis.js';

const MAX = 32;
// Refusals that a client can learn from: sign in, send something else, ask another way.
const REFUSED = new Set([400, 401, 403, 405, 415, 422]);

export const newProfile = () => ({ requests: 0, notFound: 0, thinks: 0, last: null, followed: new Set(), tools: new Set(), attacks: new Set(), refused: new Map(), adapted: 0 });

const add = (set, value) => { if (set.size < MAX) set.add(value); };

export function observe(profile, event) {
  profile.requests++;
  const ts = event.ts === null || event.ts === undefined || event.ts === '' ? NaN : Number(event.ts);
  if (Number.isFinite(ts)) {
    if (profile.last !== null && ts - profile.last >= THINK_MIN && ts - profile.last <= THINK_MAX) profile.thinks++;
    profile.last = profile.last === null ? ts : Math.max(profile.last, ts);
  }
  if (event.ua && profile.tools.size < 8) profile.tools.add(toolOf(String(event.ua)));
  for (const name of Array.isArray(event.techniques) ? event.techniques : []) add(profile.attacks, String(name).slice(0, 48));
  const status = Number(event.status);
  if (status === 404) profile.notFound++;
  const host = typeof event.host === 'string' ? event.host : '';
  // The guest token of the public API is no bait: anybody may ask for it.
  if (event.auth && host && host !== 'api') add(profile.followed, host);
  // The same door again, in another way, and this time it opens.
  const door = `${host} ${String(event.path || '').slice(0, 120)}`, way = `${event.method} ${event.auth ? 1 : 0} ${(Array.isArray(event.params) ? event.params : []).join(',')}`;
  if (REFUSED.has(status)) {
    if (profile.refused.size >= MAX) profile.refused.delete(profile.refused.keys().next().value);
    profile.refused.set(door, way);
  } else if (status >= 200 && status < 400 && profile.refused.has(door)) {
    if (profile.refused.get(door) !== way) profile.adapted++;
    profile.refused.delete(door);
  }
  return profile;
}

export function profileOf(events) {
  const at = (event) => Number(event.ts) || 0;
  return [...events].sort((a, b) => at(a) - at(b)).reduce(observe, newProfile());
}
