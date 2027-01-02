import { randomUUID } from 'node:crypto';
const STR = (v, n = 512) => typeof v === 'string' ? v.slice(0, n) : '';
export function eventEnvelope(input, now = Date.now()) {
  const status = Number(input.status || 0);
  const confidence = Number(input.intel_confidence);
  return Object.freeze({
    schema: 'trapman.event/v1',
    id: STR(input.rid, 80) || randomUUID(),
    occurred_at: new Date(Number(input.ts) || now).toISOString(),
    sensor_id: STR(input.sensor_id || process.env.TRAP_SENSOR_ID || 'local', 80),
    session_id: STR(input.sid, 128),
    source: { ip: STR(input.ip, 64), user_agent: STR(input.ua, 256) },
    request: { method: STR(input.method, 16).toUpperCase(), host: STR(input.host, 253), path: STR(input.path, 2048), status: Number.isInteger(status) ? status : 0 },
    visitor: {
      kind: STR(input.intel_kind, 48) || 'unknown',
      confidence: Number.isFinite(confidence) ? Math.max(0, Math.min(1, confidence)) : 0
    },
    activity: {
      authenticated_decoy: !!input.auth,
      blocked: !!input.blocked,
      planted_token: !!input.planted,
      honeytoken_scope: STR(input.honeytoken_scope, 32),
      techniques: Array.isArray(input.techniques) ? input.techniques.slice(0, 32) : [],
      ...(Array.isArray(input.findings) && input.findings.length ? { findings: input.findings.slice(0, 8).map((f) => STR(f, 48)) } : {}),
      ...(input.decoy ? { decoy: { service: STR(input.decoy.service, 16), port: Number(input.decoy.port) || 0, commands: (Array.isArray(input.decoy.commands) ? input.decoy.commands : []).slice(0, 20).map((c) => STR(c, 20)) } } : {}),
      ...(input.mcp ? { mcp: { method: STR(input.mcp.method, 32), tool: STR(input.mcp.tool, 32) } } : {})
    },
    privacy: { raw_payload_included: false }
  });
}
