import { createHmac } from 'node:crypto';
import { isIP } from 'node:net';

const str = (value, limit = 128) => typeof value === 'string' ? value.slice(0, limit) : '';
const timeOf = (event) => {
  const value = Date.parse(event?.occurred_at || '');
  return Number.isFinite(value) ? value : null;
};
const valid = (event) => !!event && typeof event === 'object' && !Array.isArray(event)
  && event.schema === 'trapman.event/v1' && str(event.id, 80) && str(event.sensor_id, 80)
  && str(event.session_id, 128) && timeOf(event) !== null;

export function buildCrossSensorInvestigations(events, {
  secret, maxEvents = 100_000, maxGroups = 10_000, windowMs = 15 * 60_000
} = {}) {
  if (!Array.isArray(events)) throw new TypeError('events must be an array');
  if (typeof secret !== 'string' || Buffer.byteLength(secret) < 32) throw new Error('correlation secret must contain at least 32 bytes');
  for (const [name, value] of Object.entries({ maxEvents, maxGroups, windowMs })) {
    if (!Number.isSafeInteger(value) || value < 1) throw new RangeError(name + ' must be a positive safe integer');
  }
  const groups = new Map(), seen = new Set();
  let accepted = 0, rejected = 0, truncated = 0, withoutAddress = 0, duplicates = 0;
  for (let index = 0; index < events.length; index++) {
    if (accepted + rejected + duplicates + withoutAddress >= maxEvents) { truncated += events.length - index; break; }
    const event = events[index];
    if (!valid(event)) { rejected++; continue; }
    if (seen.has(event.id)) { duplicates++; continue; }
    seen.add(event.id);
    const ip = str(event.source?.ip, 64).trim();
    if (!ip || !isIP(ip)) { withoutAddress++; continue; }
    const fingerprint = createHmac('sha256', secret).update(ip).digest('hex').slice(0, 32);
    let group = groups.get(fingerprint);
    if (!group) {
      if (groups.size >= maxGroups) { truncated++; continue; }
      group = { group_id: 'corr-' + fingerprint, first: timeOf(event), last: timeOf(event), sensors: new Set(), sessions: new Set(), event_ids: [], times: [] };
      groups.set(fingerprint, group);
    }
    const at = timeOf(event);
    group.first = Math.min(group.first, at);
    group.last = Math.max(group.last, at);
    group.sensors.add(str(event.sensor_id, 80));
    group.sessions.add(str(event.sensor_id, 80) + '\\0' + str(event.session_id, 128));
    if (group.event_ids.length < maxEvents) group.event_ids.push(str(event.id, 80));
    group.times.push(at);
    accepted++;
  }
  const investigations = [...groups.values()]
    .filter((group) => group.sensors.size > 1)
    .map((group) => {
      const span = group.last - group.first;
      const temporally_close = span <= windowMs;
      const sensorCount = group.sensors.size;
      return {
        group_id: group.group_id,
        sensor_count: sensorCount,
        session_count: group.sessions.size,
        event_count: group.times.length,
        first_seen: new Date(group.first).toISOString(),
        last_seen: new Date(group.last).toISOString(),
        time_span_ms: span,
        confidence: temporally_close && sensorCount >= 3 ? 'moderate' : 'low',
        evidence: [
          'same_keyed_source_address_fingerprint',
          'observed_by_multiple_sensors',
          ...(temporally_close ? ['observations_within_time_window'] : ['observations_outside_time_window'])
        ],
        event_ids: group.event_ids.sort()
      };
    })
    .sort((a, b) => a.first_seen.localeCompare(b.first_seen) || a.group_id.localeCompare(b.group_id));
  return {
    schema: 'trapman.cross-sensor-investigation/v1',
    generated_at: new Date().toISOString(),
    summary: { input_events: events.length, accepted_events: accepted, rejected_events: rejected, duplicate_events: duplicates, events_without_valid_source_address: withoutAddress, truncated_events: truncated, cross_sensor_groups: investigations.length },
    investigations
  };
}
