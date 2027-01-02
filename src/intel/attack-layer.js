import { ATTACK_MAP } from './attack-map.js';

// An ATT&CK Navigator layer (format 4.5): how many sessions showed each technique.
export function buildAttackLayer(events, name = 'Trapman observations') {
  const seen = new Map();
  for (const event of events) {
    for (const item of Array.isArray(event?.activity?.techniques) ? event.activity.techniques : []) {
      const id = typeof item === 'string' ? item : item?.id;
      if (!Object.hasOwn(ATTACK_MAP, id)) continue;
      if (!seen.has(id)) seen.set(id, new Set());
      seen.get(id).add(`${event.sensor_id}\u0000${event.session_id}`);
    }
  }
  const techniques = [...seen].sort(([a], [b]) => a.localeCompare(b))
    .map(([techniqueID, sessions]) => ({ techniqueID, score: sessions.size, comment: `${sessions.size} session${sessions.size === 1 ? '' : 's'}; heuristic, not attribution` }));
  return {
    name, versions: { layer: '4.5' }, domain: 'enterprise-attack',
    description: 'Behaviour seen by a Trapman honeypot. Hypotheses from request metadata, not proof of intent or actor.',
    gradient: { colors: ['#fff7b3', '#ff6666'], minValue: 0, maxValue: Math.max(1, ...techniques.map((t) => t.score)) },
    techniques
  };
}
