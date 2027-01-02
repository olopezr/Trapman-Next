const list = (value) => (Array.isArray(value) ? value : []);

// How much a request is worth looking at, from 0 to 10. A planted credential that gets used is
// the surest sign; an unremarkable request is the floor.
export function severity(event) {
  const ids = new Set(list(event.activity?.techniques).map((t) => t?.id));
  if (event.activity?.honeytoken_scope || event.activity?.planted_token || ids.has('T1078')) return 8;
  if (ids.has('T1190')) return 6;
  if (ids.has('T1552') || ids.has('T1110') || event.activity?.blocked || event.visitor?.kind === 'agent-or-hands-on') return 5;
  return 3;
}

const unique = (values) => [...new Set(values.filter(Boolean))];
const optional = (key, value) => (value === undefined || value === null || value === '' ? {} : { [key]: value });

export function toEcs(event) {
  const techniques = list(event.activity?.techniques), findings = list(event.activity?.findings), mcp = event.activity?.mcp, decoy = event.activity?.decoy;
  const tactics = unique(techniques.map((t) => t.tactic));
  return {
    '@timestamp': event.occurred_at,
    event: { ...optional('id', event.id), kind: 'alert', category: ['intrusion_detection'], type: ['info'], dataset: 'trapman.honeypot', severity: severity(event) },
    observer: { name: event.sensor_id, type: 'honeypot' },
    source: { ip: event.source?.ip }, user_agent: { original: event.source?.user_agent },
    http: { request: { method: event.request?.method, referrer: undefined }, response: { status_code: event.request?.status } },
    url: { path: event.request?.path, ...optional('domain', event.request?.host) },
    threat: {
      ...(techniques.length ? { framework: 'MITRE ATT&CK' } : {}),
      ...(tactics.length ? { tactic: { name: tactics } } : {}),
      technique: techniques.map((t) => ({ id: t.id, name: t.name, confidence: t.confidence }))
    },
    labels: {
      trapman_session: event.session_id, decoy_authenticated: !!event.activity?.authenticated_decoy, blocked: !!event.activity?.blocked,
      planted_token_used: !!event.activity?.planted_token,
      ...optional('trapman_visitor_kind', event.visitor?.kind), ...optional('trapman_visitor_confidence', event.visitor?.confidence),
      ...optional('trapman_honeytoken_scope', event.activity?.honeytoken_scope),
      ...(findings.length ? { trapman_findings: findings.join(',') } : {}),
      ...(mcp ? { trapman_mcp: [mcp.method, mcp.tool].filter(Boolean).join(' ') } : {})
    },
    ...(decoy ? { network: { protocol: decoy.service }, destination: { port: decoy.port } } : {})
  };
}

export function toCef(event) {
  const clean = (v) => String(v ?? '').replace(/\\/g, '\\\\').replace(/[\r\n]/g, ' ');
  const value = (v) => clean(v).replace(/=/g, '\\=');
  const header = ['CEF:0', 'Trapman', 'Trapman Next', '1.1', '100', 'Honeypot interaction', String(severity(event))].map((v, i) => (i ? clean(v).replace(/\|/g, '\\|') : v));
  const time = Date.parse(event.occurred_at);
  // Keys of the extension are separated by spaces; only the header uses pipes.
  const fields = [
    ['rt', Number.isFinite(time) ? time : ''], ['externalId', event.id], ['src', event.source?.ip], ['dhost', event.request?.host],
    ['request', `${event.request?.method ?? ''} ${event.request?.path ?? ''}`], ['suser', event.session_id]
  ];
  const custom = [
    ['ATT&CK techniques', list(event.activity?.techniques).map((t) => t.id).join(',')], ['Visitor kind', event.visitor?.kind],
    ['Findings', list(event.activity?.findings).join(',')], ['Honeytoken scope', event.activity?.honeytoken_scope]
  ];
  custom.forEach(([label, v], i) => { if (i === 0 || v) fields.push([`cs${i + 1}`, v], [`cs${i + 1}Label`, label]); });
  const extension = fields.filter(([key, v]) => key === 'cs1' || (v !== undefined && v !== '')).map(([key, v]) => `${key}=${value(v)}`).join(' ');
  return `${header.join('|')}|${extension}`;
}
