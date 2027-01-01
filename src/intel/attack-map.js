// Defensive ATT&CK technique labels. These are behavioral hypotheses, not attribution.
export const ATTACK_MAP = Object.freeze({
  'T1595': ['network scan', 'port sweep', 'path discovery'],
  'T1190': ['actuator', 'swagger', 'admin', 'debug', 'env'],
  'T1110': ['login burst', 'password spray', 'credential stuffing'],
  'T1552': ['secret', 'credential', 'token', 'private key'],
  'T1087': ['users', 'directory', 'ldap', 'staff'],
  'T1046': ['service discovery', 'netbox', 'registry'],
  'T1078': ['valid decoy token', 'decoy credential reuse'],
  'T1105': ['callback', 'download', 'payload staging']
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
  return RULES.filter(rule => rule.patterns.some(p => p.test(haystack))).map(rule => ({
    id:rule.id, name:ATTACK_MAP[rule.id][0], confidence:rule.id==='T1110' ? 0.45 : 0.62,
    evidence:'matched request metadata'
  }));
}
