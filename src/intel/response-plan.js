// Deterministic, human-reviewed response guidance from bounded cross-sensor evidence.
// This module never executes containment, blocking, or other SOAR actions.
export function buildInvestigationResponsePlans(investigations, { maxPlans = 100 } = {}) {
  if (!Array.isArray(investigations)) throw new TypeError('investigations must be an array');
  if (!Number.isInteger(maxPlans) || maxPlans < 1 || maxPlans > 1000) throw new RangeError('maxPlans must be from 1 to 1000');
  const plans = investigations.map((item) => {
    if (!item || typeof item.group_id !== 'string' || !/^corr-[a-f0-9]{32}$/.test(item.group_id)) return null;
    const sensors = Number.isInteger(item.sensor_count) && item.sensor_count > 0 ? item.sensor_count : 0;
    const sessions = Number.isInteger(item.session_count) && item.session_count > 0 ? item.session_count : 0;
    const events = Number.isInteger(item.event_count) && item.event_count > 0 ? item.event_count : 0;
    let priority = 'low';
    const rationale = [];
    if (sensors >= 3 && events >= 5) {
      priority = 'high';
      rationale.push('Evidence spans at least three sensors and five events.');
    } else if (sensors >= 2 && events >= 3) {
      priority = 'moderate';
      rationale.push('Evidence spans multiple sensors and at least three events.');
    } else {
      rationale.push('The current cross-sensor evidence is limited; retain as a low-priority lead.');
    }
    if (sessions > 1) rationale.push('More than one sensor/session context is represented.');
    if (!item.first_seen || !item.last_seen) rationale.push('One or more event timestamps are unavailable.');
    const evidence = [...new Set((Array.isArray(item.evidence) ? item.evidence : []).filter((x) => typeof x === 'string' && /^[A-Z][0-9]{4}(?:\.[0-9]{3})?$/.test(x)))].sort().slice(0, 40);
    const actions = [
      'Validate sensor clocks and compare the underlying event timelines.',
      'Check whether sensors share NAT, VPN, proxy or other egress infrastructure.',
      'Review the listed ATT&CK evidence and sampled event IDs against source telemetry.',
      'Preserve relevant event records and document the analyst decision.'
    ];
    if (priority !== 'low') actions.push('Escalate to the incident owner for a human decision on any containment action.');
    return {
      schema: 'trapman.response-plan/v1', investigation_id: item.group_id,
      priority, rationale, evidence, sensor_count: sensors, session_count: sessions,
      event_count: events, first_seen: item.first_seen || null, last_seen: item.last_seen || null,
      event_ids: (Array.isArray(item.event_ids) ? item.event_ids : []).filter((x) => typeof x === 'string').slice(0, 20),
      recommended_actions: actions, approval_required: true, automated_actions: [],
      confidence: 'heuristic', attribution: 'not-established'
    };
  }).filter(Boolean);
  const rank = { high: 0, moderate: 1, low: 2 };
  plans.sort((a, b) => rank[a.priority] - rank[b.priority] || (b.last_seen || '').localeCompare(a.last_seen || '') || a.investigation_id.localeCompare(b.investigation_id));
  const bounded = plans.slice(0, maxPlans);
  return { schema: 'trapman.response-plans/v1', summary: { plans: bounded.length, high: bounded.filter((p) => p.priority === 'high').length, moderate: bounded.filter((p) => p.priority === 'moderate').length, low: bounded.filter((p) => p.priority === 'low').length }, plans: bounded };
}
