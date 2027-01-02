// Conservative, explainable sequence heuristics over normalized request metadata only.
const AUTH_SEGMENTS = new Set(['login','log-in','signin','sign-in','auth','oauth','token','session']);
const DISCOVERY_SEGMENTS = new Set(['admin','actuator','swagger','openapi','.git','.env','config','debug','metrics','health','users','accounts','ldap','api-docs']);
const SENSITIVE_SEGMENT = /config|secret|credential|private.?key|id_rsa|backup/i;
// What someone asks to see how a server takes nonsense, or to tell which product answers.
const USUAL_METHODS = new Set(['GET', 'HEAD', 'POST', 'OPTIONS', 'PUT', 'PATCH', 'DELETE']);
const CANARY_PATH = /nonexist|no-?such|does-?not-?exist|not-?a-?real|honeypot|canary/;
const SCANNER_PROBE = /^\/(?:nice ports,\/trinity\.txt\.bak|hnap1|evox\/about|sdk)$/;
// One long name without meaning, such as /kq7x2m9fj4wz: letters and digits change over and over.
const randomName = (path) => /^\/[a-z0-9]{12,40}$/.test(path) && (path.slice(1).match(/[a-z](?=\d)|\d(?=[a-z])/g)?.length ?? 0) >= 4;

// Where software that drives a model looks for a way in.
const AGENT_SURFACE = /^\/(?:llms(?:-full)?\.txt|mcp|\.well-known\/(?:mcp(?:\.json)?|agent(?:-card)?\.json|ai-plugin\.json))\/?$/;

function validEvent(event) {
  return event && typeof event === 'object' && !Array.isArray(event);
}
function timestamp(event) {
  const value = event.ts;
  if (value === null || value === undefined || value === '') return null;
  const parsed = Number(value);
  return Number.isFinite(parsed) ? parsed : null;
}
function normalizedPath(event) {
  const raw = typeof event.path === 'string' ? event.path : '';
  const path = raw.split('?')[0].toLowerCase();
  return path.startsWith('/') ? path : '/' + path;
}
function segments(path) {
  return path.split('/').filter(Boolean);
}
function isSensitivePath(path) {
  return segments(path).some((part) => part === '.env' || part === '.git' || SENSITIVE_SEGMENT.test(part));
}

export function analyzeSessionBehavior(events) {
  const list = (Array.isArray(events) ? events : [events]).filter(validEvent);
  const paths = list.map(normalizedPath).filter((path) => path !== '/');
  const uniquePaths = new Set(paths);
  const authPaths = paths.filter((path) => segments(path).some((part) => AUTH_SEGMENTS.has(part)));
  const discoveryPaths = [...new Set(paths.filter((path) => segments(path).some((part) => DISCOVERY_SEGMENTS.has(part))))];
  const sensitivePaths = [...new Set(paths.filter(isSensitivePath))];
  const times = list.map(timestamp).filter((value) => value !== null).sort((a, b) => a - b);
  const spanMs = times.length >= 2 ? times[times.length - 1] - times[0] : null;
  const findings = [];
  const probes = new Set();
  for (const event of list) {
    const method = typeof event.method === 'string' ? event.method.toUpperCase() : '';
    if (method && !USUAL_METHODS.has(method)) probes.add(`method ${method}`);
    const path = normalizedPath(event);
    if (CANARY_PATH.test(path) || SCANNER_PROBE.test(path) || randomName(path)) probes.add(path);
  }

  const surfaces = [...new Set(paths.filter((path) => AGENT_SURFACE.test(path)))];
  if (surfaces.length) {
    findings.push({
      id: 'ai-agent-surface',
      category: 'discovery',
      severity: 'low',
      confidence: surfaces.length >= 2 ? 0.65 : 0.5,
      evidence: { distinctAgentPaths: surfaces.length },
      explanation: 'Asked for files or endpoints meant for AI agents; scanners look for them too.'
    });
  }

  if (probes.size >= 2) {
    findings.push({
      id: 'honeypot-fingerprinting',
      category: 'reconnaissance',
      severity: 'medium',
      confidence: probes.size >= 3 ? 0.7 : 0.55,
      evidence: { distinctProbes: probes.size },
      explanation: 'Several requests look like tests of how the server takes nonsense, as used to recognise a honeypot or a product; ordinary scanners do this too.'
    });
  }
  if (authPaths.length >= 5) {
    findings.push({
      id: 'repeated-authentication-attempts',
      category: 'authentication',
      severity: authPaths.length >= 10 ? 'high' : 'medium',
      confidence: authPaths.length >= 10 ? 0.78 : 0.62,
      evidence: { authRequests: authPaths.length },
      explanation: 'Repeated requests targeted authentication-related paths; success or credential validity is not inferred.'
    });
  }
  if (discoveryPaths.length >= 4) {
    findings.push({
      id: 'service-and-surface-enumeration',
      category: 'discovery',
      severity: discoveryPaths.length >= 8 ? 'high' : 'medium',
      confidence: discoveryPaths.length >= 8 ? 0.76 : 0.61,
      evidence: { distinctDiscoveryPaths: discoveryPaths.length },
      explanation: 'Multiple distinct administrative, diagnostic or discovery paths were probed.'
    });
  }
  if (sensitivePaths.length >= 2) {
    findings.push({
      id: 'sensitive-resource-probing',
      category: 'credential-access',
      severity: sensitivePaths.length >= 4 ? 'high' : 'medium',
      confidence: sensitivePaths.length >= 4 ? 0.75 : 0.6,
      evidence: { distinctSensitivePaths: sensitivePaths.length },
      explanation: 'Multiple paths commonly associated with configuration or secret files were requested; no secret contents are inspected.'
    });
  }
  if (uniquePaths.size >= 8 && spanMs !== null && spanMs <= 60_000) {
    findings.push({
      id: 'rapid-path-sweep',
      category: 'scanning',
      severity: uniquePaths.size >= 20 ? 'high' : 'medium',
      confidence: uniquePaths.size >= 20 ? 0.77 : 0.63,
      evidence: { distinctPaths: uniquePaths.size, spanMs },
      explanation: 'Many distinct paths were requested within a short observed interval.'
    });
  }
  const score = Math.min(100, findings.reduce((sum, finding) => sum + Math.round(finding.confidence * (finding.severity === 'high' ? 25 : 15)), 0));
  return {
    score,
    findings,
    observations: {
      requests: list.length,
      distinctPaths: uniquePaths.size,
      authenticationRequests: authPaths.length,
      distinctDiscoveryPaths: discoveryPaths.length,
      distinctSensitivePaths: sensitivePaths.length,
      observedSpanMs: spanMs
    }
  };
}
