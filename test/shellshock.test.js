import { test } from 'node:test';
import assert from 'node:assert/strict';
import { headerAttacks, techniquesOf } from '../src/learn.js';
import { loadConfig } from '../src/config.js';
import { startApp } from '../src/app.js';
import { request } from '../scripts/client.js';

const of = ({ path = '/search', query = '', body = '', ua = 'x' }) => techniquesOf({ method: 'GET', target: path + query, path, query, body, ua });
const ask = (v) => `?q=${encodeURIComponent(v)}`;

test('Shellshock is recognised in any header', async () => {
  for (const v of ['() { :;}; /bin/bash -c "id"', '() { :; }; echo x', '() { ignored;};echo x', '() { test;};/usr/bin/id', "() { (a)=>\\' bash -c x", '() { _; } >_[$($())] { id; }', '(){:;};x']) for (const name of ['user-agent', 'referer', 'cookie', 'x-anything']) assert.deepEqual(headerAttacks({ [name]: v }), ['Shellshock'], v);
  assert.deepEqual(headerAttacks({ a: '() { :;}; x', b: '${jndi:ldap://x}' }), ['Log4Shell', 'Shellshock']);
  const app = await startApp(loadConfig({ TRAP_PORT: '0', DASH_PORT: '0', TRAP_DELAY_MS: '0' }), 'test-secret-test-secret-test-secret', { persist: false });
  try {
    await request('http://www.tarnwick.localhost/cgi-bin/status', { port: app.port, headers: { referer: '() { :;}; id' } });
    assert.deepEqual([...[...app.telemetry.sessions.values()][0].techniques.keys()], ['Shellshock']);
  } finally { await app.close(); }
});

test('ordinary headers and scripts are not taken for it', () => {
  assert.deepEqual(headerAttacks({ 'user-agent': 'Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko)', cookie: 'a=(); b={x}; c={;}', accept: 'text/html;q=0.9' }), []);
  for (const q of ['function(){return;}', '() { debugger; }', 'function(){return;};x()', 'function(){ stop; }; id = 3', 'function(){ stop; }; echo(1)', 'a(){_;}', 'f() { return 1; }', 'function () { x(); }', '() => {}']) { assert.ok(!of({ query: ask(q) }).includes('Shellshock'), q); assert.deepEqual(headerAttacks({ a: q }), [], q); }
});

test('the search stays quick, whatever is sent', () => {
  for (const s of ['()', '(){', '(){:', '(){%20'].map((x) => x.repeat(20000))) {
    const from = performance.now();
    of({ query: `?q=${s}`, body: s });
    assert.ok(performance.now() - from < 250, s.slice(0, 20));
  }
});
