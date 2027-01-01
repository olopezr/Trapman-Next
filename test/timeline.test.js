import { test } from 'node:test';
import assert from 'node:assert/strict';
import { buildInvestigationTimeline } from '../src/intel/timeline.js';

const event = (id, at, extra = {}) => ({
  schema: 'trapman.event/v1', id, occurred_at: new Date(at).toISOString(),
  sensor_id: 'edge-a', session_id: 'session-1',
  request: { method: 'GET', host: 'portal.example', path: '/admin', status: 404 },
  visitor: { kind: 'automation-or-script' }, activity: { techniques: ['T1595'] }, ...extra
});

test('timeline sorts events by event time and aggregates evidence deterministically', () => {
  const result = buildInvestigationTimeline([
    event('late', 3000, { activity: { techniques: ['T1190', 'T1595'] } }),
    event('early', 1000),
    event('middle', 2000, { request: { method: 'POST', host: 'portal.example', path: '/login', status: 401 } })
  ]);
  assert.equal(result.sessions.length, 1);
  const session = result.sessions[0];
  assert.deepEqual(session.events.map((item) => item.id), ['early', 'middle', 'late']);
  assert.equal(session.event_count, 3);
  assert.deepEqual(session.techniques, [{ id: 'T1190', count: 1 }, { id: 'T1595', count: 3 }]);
  assert.equal(session.statuses.find((item) => item.status === 401).count, 1);
});

test('timeline separates sensors and sessions and rejects malformed envelopes', () => {
  const other = event('other', 2000, { sensor_id: 'edge-b', session_id: 'session-2' });
  const result = buildInvestigationTimeline([event('one', 1000), other, null, { schema: 'wrong' }]);
  assert.equal(result.sessions.length, 2);
  assert.equal(result.summary.rejected_events, 2);
});

test('timeline applies explicit event and session bounds', () => {
  const result = buildInvestigationTimeline([
    event('a', 1000), event('b', 2000), event('c', 3000, { session_id: 'session-2' })
  ], { maxEvents: 1, maxSessions: 1 });
  assert.equal(result.summary.accepted_events, 1);
  assert.equal(result.summary.truncated_events, 2);
  assert.equal(result.sessions[0].event_count, 1);
});

test('timeline rejects invalid limits and non-array input', () => {
  assert.throws(() => buildInvestigationTimeline({}), /array/);
  assert.throws(() => buildInvestigationTimeline([], { maxEvents: 0 }), /positive safe integers/);
});
