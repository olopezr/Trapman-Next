// Deterministic, privacy-minimized investigation timelines from Trapman event envelopes.
const text = (value, limit = 256) => typeof value === 'string' ? value.slice(0, limit) : '';
function eventTime(event) {
  const value = Date.parse(event?.occurred_at || '');
  return Number.isFinite(value) ? value : null;
}
function validEvent(event) {
  return !!event && typeof event === 'object' && !Array.isArray(event)
    && event.schema === 'trapman.event/v1' && text(event.id, 80) && text(event.sensor_id, 80)
    && text(event.session_id, 128) && eventTime(event) !== null;
}
export function buildInvestigationTimeline(input, { maxEvents = 100_000, maxSessions = 20_000 } = {}) {
  if (!Array.isArray(input)) throw new TypeError('events must be an array');
  if (!Number.isSafeInteger(maxEvents) || maxEvents < 1 || !Number.isSafeInteger(maxSessions) || maxSessions < 1) throw new RangeError('timeline limits must be positive safe integers');
  const groups = new Map();
  let accepted = 0, rejected = 0, truncated = 0;
  for (const event of input) {
    if (!validEvent(event)) { rejected++; continue; }
    if (accepted >= maxEvents) { truncated++; continue; }
    const key = event.sensor_id + '\\0' + event.session_id;
    let group = groups.get(key);
    if (!group) {
      if (groups.size >= maxSessions) { truncated++; continue; }
      group = { sensor_id: text(event.sensor_id, 80), session_id: text(event.session_id, 128), events: [] };
      groups.set(key, group);
    }
    group.events.push(event); accepted++;
  }
  const sessions = [...groups.values()].map((group) => {
    const ordered = group.events.map((event) => ({ event, at: eventTime(event) }))
      .sort((a, b) => a.at - b.at || text(a.event.id, 80).localeCompare(text(b.event.id, 80)));
    const techniques = new Map(), statuses = new Map(), kinds = new Map(), findings = new Set();
    for (const { event } of ordered) {
      for (const item of Array.isArray(event.activity?.techniques) ? event.activity.techniques : []) {
        const id = text(typeof item === 'string' ? item : item?.id, 32);
        if (id) techniques.set(id, (techniques.get(id) || 0) + 1);
      }
      for (const id of Array.isArray(event.activity?.findings) ? event.activity.findings.slice(0, 8) : []) { if (text(id, 48)) findings.add(text(id, 48)); }
      const status = Number(event.request?.status);
      if (Number.isInteger(status) && status >= 100 && status <= 599) statuses.set(status, (statuses.get(status) || 0) + 1);
      const kind = text(event.visitor?.kind, 48) || 'unknown';
      kinds.set(kind, (kinds.get(kind) || 0) + 1);
    }
    return {
      sensor_id: group.sensor_id, session_id: group.session_id,
      first_seen: new Date(ordered[0].at).toISOString(),
      last_seen: new Date(ordered[ordered.length - 1].at).toISOString(),
      event_count: ordered.length,
      findings: [...findings].sort(),
      techniques: [...techniques].sort(([a], [b]) => a.localeCompare(b)).map(([id, count]) => ({ id, count })),
      statuses: [...statuses].sort(([a], [b]) => a - b).map(([status, count]) => ({ status, count })),
      visitor_kinds: [...kinds].sort(([a], [b]) => a.localeCompare(b)).map(([kind, count]) => ({ kind, count })),
      events: ordered.map(({ event, at }) => ({
        id: text(event.id, 80), occurred_at: new Date(at).toISOString(),
        method: text(event.request?.method, 16), host: text(event.request?.host, 253),
        path: text(event.request?.path, 2048), status: Number.isInteger(Number(event.request?.status)) ? Number(event.request.status) : 0,
        visitor_kind: text(event.visitor?.kind, 48) || 'unknown',
        techniques: (Array.isArray(event.activity?.techniques) ? event.activity.techniques : [])
          .map((item) => text(typeof item === 'string' ? item : item?.id, 32)).filter(Boolean)
      }))
    };
  }).sort((a, b) => a.first_seen.localeCompare(b.first_seen) || a.sensor_id.localeCompare(b.sensor_id) || a.session_id.localeCompare(b.session_id));
  return { schema: 'trapman.investigation/v1', generated_at: new Date().toISOString(), summary: { input_events: input.length, accepted_events: accepted, rejected_events: rejected, truncated_events: truncated, sessions: sessions.length }, sessions };
}
