// Builds a privacy-minimised view from correlation metadata already attached by the federation collector.
// This is evidence grouping, not identity resolution or attribution.
export function buildCrossSensorView(events, { maxEvents = 5000, maxGroups = 100 } = {}) {
  if (!Array.isArray(events)) throw new TypeError('events must be an array');
  if (!Number.isInteger(maxEvents) || maxEvents < 1 || maxEvents > 100_000) throw new RangeError('maxEvents must be from 1 to 100000');
  if (!Number.isInteger(maxGroups) || maxGroups < 1 || maxGroups > 10_000) throw new RangeError('maxGroups must be from 1 to 10000');
  const groups = new Map();
  let examined = 0, ignored = 0;
  for (const event of events.slice(-maxEvents)) {
    examined++;
    const id = event?.correlation?.group_id;
    if (typeof id !== 'string' || !/^corr-[a-f0-9]{32}$/.test(id)) { ignored++; continue; }
    let group = groups.get(id);
    if (!group) {
      if (groups.size >= maxGroups) { ignored++; continue; }
      group = { group_id: id, sensors: new Set(), sessions: new Set(), event_ids: [], evidence: new Set(), first_seen: null, last_seen: null, event_count: 0 };
      groups.set(id, group);
    }
    const sensor = String(event.federation_sensor_id || event.sensor_id || 'unknown').slice(0, 80);
    const session = typeof event.session_id === 'string' ? event.session_id.slice(0, 120) : '';
    const time = Date.parse(event.occurred_at || '');
    if (Number.isFinite(time)) {
      const iso = new Date(time).toISOString();
      if (!group.first_seen || iso < group.first_seen) group.first_seen = iso;
      if (!group.last_seen || iso > group.last_seen) group.last_seen = iso;
    }
    group.sensors.add(sensor);
    if (session) group.sessions.add(sensor + ':' + session);
    if (typeof event.id === 'string' && group.event_ids.length < 20) group.event_ids.push(event.id.slice(0, 128));
    for (const technique of (Array.isArray(event.activity?.techniques) ? event.activity.techniques : []).slice(0, 12)) {
      if (typeof technique?.id === 'string') group.evidence.add(technique.id.slice(0, 32));
    }
    group.event_count++;
  }
  const investigations = [...groups.values()].map((g) => ({
    group_id: g.group_id, sensor_count: g.sensors.size, sensors: [...g.sensors].sort(),
    session_count: g.sessions.size, event_count: g.event_count, first_seen: g.first_seen,
    last_seen: g.last_seen, evidence: [...g.evidence].sort(), event_ids: g.event_ids
  })).sort((a, b) => (b.last_seen || '').localeCompare(a.last_seen || '') || a.group_id.localeCompare(b.group_id));
  return { summary: { examined_events: examined, correlated_events: investigations.reduce((n, g) => n + g.event_count, 0), groups: investigations.length, ignored_events: ignored }, investigations };
}
