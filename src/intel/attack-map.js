// Defensive ATT&CK technique labels. These are behavioral hypotheses, not attribution.
export const ATTACK_MAP = Object.freeze({
  'T1595': ['Active Scanning', 'network scan', 'port sweep', 'path discovery'],
  'T1190': ['Exploit Public-Facing Application', 'actuator', 'swagger', 'admin', 'debug', 'env'],
  'T1110': ['Brute Force', 'login burst', 'password spray', 'credential stuffing'],
  'T1552': ['Unsecured Credentials', 'secret', 'credential', 'token', 'private key'],
  'T1087': ['Account Discovery', 'users', 'directory', 'ldap', 'staff'],
  'T1046': ['Network Service Discovery', 'service discovery', 'netbox', 'registry'],
  'T1078': ['Valid Accounts', 'validated honeytoken reuse'],
  'T1105': ['Ingress Tool Transfer', 'callback', 'download', 'payload staging']
});
const RULES = [
  { id:'T1595', patterns:[/\bOPTIONS\b/i,/\/robots\.txt/i,/\/\.well-known\//i,/\/wp-(?:admin|login)/i,/\/\.git/i] },
  { id:'T1190', patterns:[/actuator/i,/swagger/i,/openapi/i,/\/debug/i,/\/server-status/i,/\/\.env/i] },
  { id:'T1110', patterns:[/\/login/i,/\/auth/i,/\/token/i,/\/session/i] },
  { id:'T1552', patterns:[/password|passwd|secret|credential|private.?key|api.?key/i] },
  { id:'T1087', patterns:[/ldap|directory|users|staff|accounts/i] },
  { id:'T1046', patterns:[/netbox|registry|monitor|inventory|discovery/i] },
  { id:'T1105', patterns:[/callback|webhook|download|upload|payload/i] }
];
export function mapTechniques(event) {
  const haystack = [event.method,event.path,event.query,event.ua,event.body_hint].filter(Boolean).join(' ');
  const matches = RULES.filter(rule => rule.patterns.some(p => p.test(haystack))).map(rule => ({
    id:rule.id, name:ATTACK_MAP[rule.id][0], confidence:rule.id==='T1110' ? 0.45 : 0.62,
    evidence:'matched request metadata'
  }));
  if (event.mcp_tool === 'get_connector') matches.push({ id:'T1552', name:ATTACK_MAP.T1552[0], confidence:0.62, evidence:'asked the decoy MCP server for a connector credential' });
  if (event.honeytoken_scope) matches.push({ id:'T1078', name:ATTACK_MAP.T1078[0], confidence:0.92, evidence:'validated synthetic honeytoken presented' });
  return [...new Map(matches.map(item => [item.id, item])).values()];
}
