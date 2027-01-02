import http from 'node:http';
import { readFileSync } from 'node:fs';
import { readFile } from 'node:fs/promises';
import { buildInvestigationTimeline } from './intel/timeline.js';
import { buildCrossSensorView } from './intel/correlation-view.js';
import { buildInvestigationResponsePlans } from './intel/response-plan.js';
import { IncidentError } from './incidents/store.js';

const icon = readFileSync(new URL('./favicon.svg', import.meta.url));
const html = readFileSync(new URL('./dashboard.html', import.meta.url));
const js = readFileSync(new URL('./dashboard.client.js', import.meta.url));
const loginHtml = readFileSync(new URL('./login.html', import.meta.url));
const loginJs = readFileSync(new URL('./login.client.js', import.meta.url));
const mapJs = readFileSync(new URL('./map.client.js', import.meta.url));
// Room for the largest incident: a 2000 character summary and 100 evidence IDs, also when escaped.
const INCIDENT_BODY = 128 * 1024;

export function createDashboard({ access, telemetry, capture, eventSpool, incidentStore, adapt, firewall, domain = '', company = '' }) {
  const answer = (req, res) => {
    const send = (status, type, body, more = {}) => res.writeHead(status, {
      ...more,
      'Content-Type': type, 'Cache-Control': 'no-store', 'X-Content-Type-Options': 'nosniff', 'Referrer-Policy': 'no-referrer',
      'Content-Security-Policy': "default-src 'none'; script-src 'self'; style-src 'unsafe-inline'; img-src 'self'; connect-src 'self'; frame-ancestors 'none'",
    }).end(body);
    // Only local names: keeps a web page from reaching this through DNS rebinding.
    if (!/^(localhost|127\.0\.0\.1|\[::1\])(:\d+)?$/.test(req.headers.host || '')) return send(403, 'text/plain', 'Local access only\n');
    let url;
    try { url = new URL(req.url, 'http://x'); } catch { return send(400, 'text/plain', 'Bad request\n'); }
    const path = url.pathname, run = url.searchParams.get('run') ?? ''; // '' is the newest run
    const json = (body) => (body ? send(200, 'application/json', JSON.stringify(body)) : send(404, 'text/plain', 'Not found\n'));
    const known = access.allows(req.headers.cookie), incidentPost = req.method === 'POST' && (/^\/api\/incidents$/.test(path) || /^\/api\/incidents\/[0-9a-f-]{36}\/(state|decisions)$/.test(path)), post = req.method === 'POST' && (['/login', '/logout', '/api/runs'].includes(path) || incidentPost);
    // Only from this page itself: another site cannot send this pair unasked.
    if (post && (req.headers.origin !== `http://${req.headers.host}` || req.headers['content-type'] !== 'application/json')) return send(403, 'text/plain', 'Use the dashboard\n');
    const body = (done, max = 2000) => {
      let text = '';
      req.setEncoding('utf8').on('data', (c) => {
        if (res.headersSent) return;
        text += c;
        if (text.length > max) send(413, 'text/plain', 'Too large\n', { Connection: 'close' });
      }).on('end', async () => { if (res.headersSent) return; try { await done(text); } catch (e) { failed(res, e); } });
    };
    if (post && path === '/login') {
      body((text) => {
        let cookie = null;
        try { cookie = access.login(JSON.parse(text)?.token); } catch { /* not JSON */ }
        if (cookie) send(204, 'text/plain', undefined, { 'Set-Cookie': cookie });
        else send(401, 'text/plain', access.hash ? 'This token is not valid.' : 'No token has been made yet.');
      });
      return undefined;
    }
    if (req.method === 'GET' && path === '/favicon.svg') return send(200, 'image/svg+xml', icon);
    if (!known) {
      if (req.method === 'GET' && path === '/') return send(200, 'text/html; charset=utf-8', loginHtml);
      if (req.method === 'GET' && path === '/login.js') return send(200, 'text/javascript; charset=utf-8', loginJs);
      return send(401, 'text/plain', 'Sign in first\n');
    }
    if (post && path === '/logout') return send(204, 'text/plain', undefined, { 'Set-Cookie': access.logout() });
    if (incidentPost) {
      if (!incidentStore) return send(503, 'text/plain', 'Incident response is unavailable\n');
      body(async (text) => {
        let input;
        try { input = JSON.parse(text); } catch { return send(400, 'text/plain', 'Invalid JSON\n'); }
        try {
          if (path === '/api/incidents') return send(201, 'application/json', JSON.stringify(await incidentStore.create(input)));
          const match = /^\/api\/incidents\/([0-9a-f-]{36})\/(state|decisions)$/.exec(path);
          if (!match) return send(404, 'text/plain', 'Not found\n');
          const result = match[2] === 'state'
            ? await incidentStore.transition(match[1], input.state, input.note)
            : await incidentStore.decide(match[1], input);
          return send(200, 'application/json', JSON.stringify(result));
        } catch (error) {
          if (!(error instanceof IncidentError)) throw error;
          return send(error.status, 'application/json', JSON.stringify({ error: error.message }));
        }
      }, INCIDENT_BODY);
      return undefined;
    }
    if (post) {
      body(async (text) => {
        try { send(200, 'application/json', JSON.stringify(await telemetry.startRun(JSON.parse(text)))); } catch (e) { send(409, 'text/plain', e.message); }
      });
      return undefined;
    }
    if (req.method !== 'GET') return send(405, 'text/plain', 'Not allowed\n');
    if (path === '/') return send(200, 'text/html; charset=utf-8', html);
    if (path === '/client.js') return send(200, 'text/javascript; charset=utf-8', js);
    if (path === '/map.js') return send(200, 'text/javascript; charset=utf-8', mapJs);
    if (path === '/api/overview') { const o = telemetry.overview(run); return json(o && { ...o, company, domain, capture: capture?.state() ?? null, events: eventSpool?.stats() ?? null, adapt: { ...adapt?.state(), firewall } }); }
    if (path === '/api/incidents') {
      if (!incidentStore) return send(503, 'text/plain', 'Incident response is unavailable\n');
      const requested = Number(url.searchParams.get('limit') || 100);
      const limit = Number.isFinite(requested) ? Math.max(1, Math.min(500, Math.floor(requested))) : 100;
      return json(incidentStore.list({ limit }));
    }
    if (path === '/api/investigations') {
      if (!eventSpool?.file) return json(null);
      const requested = Number(url.searchParams.get('limit') || 2000);
      const limit = Number.isFinite(requested) ? Math.max(1, Math.min(5000, Math.floor(requested))) : 2000;
      readFile(eventSpool.file, 'utf8').then((raw) => {
        const lines = raw.split('\n').filter(Boolean).slice(-limit);
        const events = [];
        let malformed = 0;
        for (const line of lines) {
          try { events.push(JSON.parse(line)); } catch { malformed++; }
        }
        const timeline = buildInvestigationTimeline(events, { maxEvents: limit, maxSessions: 5000 });
        timeline.summary.malformed_json_lines = malformed;
        timeline.sessions = timeline.sessions.sort((a, b) => a.last_seen.localeCompare(b.last_seen)).slice(-50).reverse();
        send(200, 'application/json', JSON.stringify(timeline));
      }).catch((error) => {
        if (error.code === 'ENOENT') return json(null);
        failed(res, error);
      });
      return undefined;
    }
    if (path === '/api/correlations') {
      if (!eventSpool?.file) return json(null);
      const requested = Number(url.searchParams.get('limit') || 5000);
      const limit = Number.isFinite(requested) ? Math.max(1, Math.min(100000, Math.floor(requested))) : 5000;
      readFile(eventSpool.file, 'utf8').then((raw) => {
        const lines = raw.split(/\r?\n/).filter(Boolean).slice(-limit);
        const events = [];
        for (const line of lines) { try { events.push(JSON.parse(line)); } catch { /* malformed lines are ignored */ } }
        send(200, 'application/json', JSON.stringify(buildCrossSensorView(events, { maxEvents: limit, maxGroups: 100 })));
      }).catch((error) => { if (error.code === 'ENOENT') return json(null); failed(res, error); });
      return undefined;
    }
    if (path === '/api/response-plans') {
      if (!eventSpool?.file) return json(null);
      const requested = Number(url.searchParams.get('limit') || 5000);
      const limit = Number.isFinite(requested) ? Math.max(1, Math.min(100000, Math.floor(requested))) : 5000;
      readFile(eventSpool.file, 'utf8').then((raw) => {
        const lines = raw.split(/\r?\n/).filter(Boolean).slice(-limit);
        const events = [];
        for (const line of lines) { try { events.push(JSON.parse(line)); } catch { /* malformed lines are ignored */ } }
        const correlated = buildCrossSensorView(events, { maxEvents: limit, maxGroups: 100 });
        send(200, 'application/json', JSON.stringify(buildInvestigationResponsePlans(correlated.investigations, { maxPlans: 100 })));
      }).catch((error) => { if (error.code === 'ENOENT') return json(null); failed(res, error); });
      return undefined;
    }
    if (path === '/api/learned') return json(telemetry.view(run || 'all')?.knowledge.report());
    const net = /^\/api\/map\/([0-9a-f]{8})$/.exec(path);
    if (net) { const map = telemetry.map(net[1], run); return json(map && { domain, ...map }); }
    const m = /^\/api\/sessions\/([0-9a-f]{8})$/.exec(path);
    return json(m && telemetry.detail(m[1], run));
  };
  // Maze and dashboard share a process. A token file that cannot be read, such as one that
  // was copied back as root, must not take the maze down with it.
  const failed = (res, e) => {
    console.error('dashboard failed:', e.message);
    if (!res.headersSent) res.writeHead(500, { 'Content-Type': 'text/plain', 'Cache-Control': 'no-store' });
    res.end('The dashboard cannot answer: see the log of the service\n');
  };
  return http.createServer((req, res) => { try { answer(req, res); } catch (e) { failed(res, e); } });
}
