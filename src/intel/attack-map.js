// Defensive ATT&CK technique labels. These are behavioral hypotheses, not attribution.
const TACTICS = {
  reconnaissance: ['TA0043', 'Reconnaissance'], initialAccess: ['TA0001', 'Initial Access'],
  credentialAccess: ['TA0006', 'Credential Access'], discovery: ['TA0007', 'Discovery'],
  commandAndControl: ['TA0011', 'Command and Control']
};
export const ATTACK_MAP = Object.freeze({
  T1595: { name: 'Active Scanning', tactic: TACTICS.reconnaissance },
  T1190: { name: 'Exploit Public-Facing Application', tactic: TACTICS.initialAccess },
  T1110: { name: 'Brute Force', tactic: TACTICS.credentialAccess },
  T1552: { name: 'Unsecured Credentials', tactic: TACTICS.credentialAccess },
  T1087: { name: 'Account Discovery', tactic: TACTICS.discovery },
  T1046: { name: 'Network Service Discovery', tactic: TACTICS.discovery },
  T1078: { name: 'Valid Accounts', tactic: TACTICS.initialAccess },
  T1105: { name: 'Ingress Tool Transfer', tactic: TACTICS.commandAndControl }
});

// Guesses from the method, path, query and user-agent alone.
const RULES = [
  { id: 'T1595', patterns: [/\bOPTIONS\b/i, /\/robots\.txt/i, /\/\.well-known\//i, /\/wp-(?:admin|login)/i, /\/\.git/i] },
  { id: 'T1190', patterns: [/actuator/i, /swagger/i, /openapi/i, /\/debug/i, /\/server-status/i, /\/\.env/i] },
  { id: 'T1552', patterns: [/password|passwd|secret|credential|private.?key|api.?key/i] },
  { id: 'T1087', patterns: [/ldap|directory|users|staff|accounts/i] },
  { id: 'T1046', patterns: [/netbox|registry|monitor|inventory|discovery/i] },
  { id: 'T1105', patterns: [/callback|webhook|download|upload|payload/i] }
];
// What the maze itself recognised in the request (learn.js), which also reads query and body.
const LABELS = Object.freeze({
  'SQL injection': 'T1190', 'Path traversal': 'T1190', 'Command injection': 'T1190', 'Cross-site scripting': 'T1190',
  'Code injection': 'T1190', 'Unsafe deserialization': 'T1190', 'Template injection': 'T1190', 'Log4Shell': 'T1190',
  'Server-side request forgery': 'T1190', 'XML entity injection': 'T1190', 'NoSQL injection': 'T1190', 'Shellshock': 'T1190',
  'Access control bypass': 'T1190', 'Secret file hunting': 'T1552', 'Admin access attempt': 'T1595',
  'API schema reading': 'T1595', 'Debug endpoint probing': 'T1595', 'Method probing': 'T1595', 'Open proxy probing': 'T1595'
});
const AUTH_PATH = /\/(?:log-?in|sign-?in|auth|oauth|token|session)(?:\/|$)/i;

const technique = (id, confidence, evidence) => ({ id, name: ATTACK_MAP[id].name, tactic: ATTACK_MAP[id].tactic[1], confidence, evidence });

export function mapTechniques(event) {
  const haystack = [event.method, event.path, event.query, event.ua, event.body_hint].filter(Boolean).join(' ');
  const matches = RULES.filter((rule) => rule.patterns.some((p) => p.test(haystack))).map((rule) => technique(rule.id, 0.62, 'matched request metadata'));
  for (const label of Array.isArray(event.techniques) ? event.techniques : []) {
    if (typeof label === 'string' && Object.hasOwn(LABELS, label)) matches.push(technique(LABELS[label], 0.75, `recognised in the request: ${label}`));
  }
  if (event.mcp_tool === 'get_connector') matches.push(technique('T1552', 0.62, 'asked the decoy MCP server for a connector credential'));
  if (event.honeytoken_scope) matches.push(technique('T1078', 0.92, 'validated synthetic honeytoken presented'));
  if (event.planted_token) matches.push(technique('T1078', 0.9, 'a token planted in the maze was used'));
  // One entry for each technique, with the strongest evidence for it.
  const best = new Map();
  for (const item of matches) if (!(best.get(item.id)?.confidence >= item.confidence)) best.set(item.id, item);
  return [...best.values()];
}

// The techniques of one request, as its event reports them. Guessing passwords shows only in
// the session: one sign-in is not an attack on it.
export function requestTechniques(event, behavior) {
  const found = mapTechniques(event);
  if (AUTH_PATH.test(String(event.path || '')) && behavior?.findings?.some((f) => f.id === 'repeated-authentication-attempts')) {
    found.push(technique('T1110', 0.6, 'repeated sign-in requests in the session'));
  }
  return found;
}
