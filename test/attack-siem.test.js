import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mapTechniques, requestTechniques } from '../src/intel/attack-map.js';
import { buildAttackLayer } from '../src/intel/attack-layer.js';
import { classifyVisitor } from '../src/intel/classifier.js';
import { toCef, toEcs, severity } from '../src/siem/format.js';
import { techniquesOf } from '../src/learn.js';

const ids = (found) => found.map((t) => t.id).sort();

test('what the maze recognises in a query or body reaches ATT&CK', () => {
  const techniques = techniquesOf({ method: 'GET', target: '/search', path: '/search', query: "?q=1' or '1'='1", body: '', ua: 'x' });
  const found = mapTechniques({ method: 'GET', path: '/search', techniques });
  assert.deepEqual(ids(found), ['T1190']);
  assert.equal(found[0].tactic, 'Initial Access');
  assert.match(found[0].evidence, /SQL injection/);
  assert.deepEqual(mapTechniques({ path: '/x', techniques: ['constructor', 'no such label', { id: 'T1' }] }), []);
});

test('one sign-in is not brute force, many are', () => {
  const tries = Array.from({ length: 6 }, (_, i) => ({ ts: i, method: 'POST', path: '/login' }));
  assert.deepEqual(ids(classifyVisitor(tries.slice(0, 1)).techniques), []);
  const { behavior, techniques } = classifyVisitor(tries);
  assert.ok(ids(techniques).includes('T1110'));
  assert.deepEqual(ids(requestTechniques(tries[5], behavior)), ['T1110']);
  assert.deepEqual(ids(requestTechniques({ path: '/favicon.ico' }, behavior)), []);
});

const event = {
  id: 'e1', occurred_at: '2027-01-02T10:00:00.000Z', sensor_id: 'edge-a', session_id: 's=1',
  source: { ip: '192.0.2.1', user_agent: 'curl' }, request: { method: 'GET', host: 'git', path: '/a|b=c\nd', status: 200 },
  visitor: { kind: 'agent-or-hands-on', confidence: 0.7 },
  activity: { honeytoken_scope: 'git', findings: ['honeypot-fingerprinting'], techniques: mapTechniques({ honeytoken_scope: 'git' }), mcp: { method: 'tools/call', tool: 'get_connector' } }
};

test('SIEM records carry classification, findings and severity', () => {
  const ecs = toEcs(event);
  assert.equal(ecs.event.severity, 8);
  assert.equal(ecs.url.domain, 'git');
  assert.deepEqual(ecs.threat.tactic.name, ['Initial Access']);
  assert.equal(ecs.labels.trapman_visitor_kind, 'agent-or-hands-on');
  assert.equal(ecs.labels.trapman_findings, 'honeypot-fingerprinting');
  assert.equal(ecs.labels.trapman_mcp, 'tools/call get_connector');
  assert.equal(severity({}), 3);
});

test('CEF keeps pipes to the header and spaces between the extension keys', () => {
  const line = toCef(event);
  assert.equal(line.includes('\n'), false);
  const header = line.split('|').slice(0, 7);
  assert.deepEqual(header, ['CEF:0', 'Trapman', 'Trapman Next', '1.1', '100', 'Honeypot interaction', '8']);
  assert.match(line, /\|rt=1798884000000 externalId=e1 src=192\.0\.2\.1 dhost=git request=GET \/a\|b\\=c d suser=s\\=1 cs1=T1078 cs1Label=ATT&CK techniques cs2=agent-or-hands-on cs2Label=Visitor kind /);
  assert.match(toCef({}), /\|3\|request= /);
});

test('the Navigator layer counts sessions, not requests, and only known techniques', () => {
  const at = (session_id, techniques) => ({ sensor_id: 'a', session_id, activity: { techniques } });
  const layer = buildAttackLayer([at('1', [{ id: 'T1190' }]), at('1', ['T1190']), at('2', ['T1190', 'T9999', '__proto__']), null]);
  assert.equal(layer.versions.layer, '4.5');
  assert.deepEqual(layer.techniques.map((t) => [t.techniqueID, t.score]), [['T1190', 2]]);
  assert.equal(layer.gradient.maxValue, 2);
});
