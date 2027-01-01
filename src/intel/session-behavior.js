// Conservative, explainable sequence heuristics over normalized request metadata only.
const AUTH_SEGMENTS = new Set(['login','log-in','signin','sign-in','auth','oauth','token','session']);
const DISCOVERY_SEGMENTS = new Set(['admin','actuator','swagger','openapi','.git','.env','config','debug','metrics','health','users','accounts','ldap','api-docs']);
const SENSITIVE_SEGMENT = /config|secret|credential|private.?key|id_rsa|backup/i;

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
