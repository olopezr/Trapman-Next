import { test } from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { mkdtemp, readFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { startApp } from '../src/app.js';
import { loadConfig } from '../src/config.js';
import { classifyVisitor } from '../src/intel/classifier.js';

const LATEST = '2026-07-28';
const META = { 'io.modelcontextprotocol/protocolVersion': LATEST, 'io.modelcontextprotocol/clientCapabilities': {} };

async function fixture(t, env = { TRAP_MCP: '1' }) {
  const dir = await mkdtemp(join(tmpdir(), 'trapman-mcp-'));
  const app = await startApp(loadConfig({ TRAP_DATA_DIR: dir, TRAP_PORT: '0', DASH_PORT: '0', TRAP_DELAY_MS: '0', ...env }), 'm'.repeat(64));
  let closed = false;
  const close = async () => { if (!closed) { closed = true; await app.close(); } };
  t.after(async () => { await close(); await rm(dir, { recursive: true, force: true }); });
  const send = (method, path, body, headers = {}, host = 'api.tarnwick.localhost') => new Promise((resolve, reject) => {
    const req = http.request({ host: '127.0.0.1', port: app.port, method, path, headers: { host, connection: 'close', ...(body === undefined ? {} : { 'content-type': 'application/json' }), ...headers } }, (res) => {
      let text = '';
      res.setEncoding('utf8').on('data', (c) => { text += c; }).on('end', () => { let json = null; try { json = JSON.parse(text); } catch { /* not JSON */ } resolve({ status: res.statusCode, headers: res.headers, text, json }); });
    });
    req.on('error', reject);
    req.end(body === undefined ? undefined : typeof body === 'string' ? body : JSON.stringify(body));
  });
  const rpc = (method, params = {}, { token, id = 1, headers = {} } = {}) => send('POST', '/mcp', { jsonrpc: '2.0', id, method, params }, { ...headers, ...(token ? { authorization: `Bearer ${token}` } : {}) });
  const modern = (method, params = {}, opts = {}) => rpc(method, { ...params, _meta: META }, { ...opts, headers: { 'mcp-protocol-version': LATEST, 'mcp-method': method, ...opts.headers } });
  const guest = async () => (await send('POST', '/v1/auth/guest', {})).json.access_token;
  return { app, dir, send, rpc, modern, guest, close };
}

test('the decoy MCP server is off unless asked for', async (t) => {
  const { rpc, send } = await fixture(t, {});
  assert.ok((await rpc('tools/list')).status >= 400);
  assert.doesNotMatch((await send('GET', '/developers', undefined, {}, 'tarnwick.localhost')).text, /\/mcp/);
});

test('both protocol generations discover the tools without a token', async (t) => {
  const { rpc, modern, send } = await fixture(t);
  const found = await modern('server/discover');
  assert.equal(found.status, 200);
  assert.equal(found.json.result.resultType, 'complete');
  assert.ok(found.json.result.supportedVersions.includes(LATEST));
  const listed = (await modern('tools/list')).json.result;
  assert.deepEqual(listed.tools.map((tool) => tool.name), ['get_connector', 'list_integrations']);
  assert.equal(listed.cacheScope, 'private');
  assert.ok(Number.isInteger(listed.ttlMs));
  const hello = (await rpc('initialize', { protocolVersion: '2025-06-18', capabilities: {} })).json.result;
  assert.equal(hello.protocolVersion, '2025-06-18');
  assert.equal(hello.resultType, undefined);
  assert.equal((await send('POST', '/mcp', { jsonrpc: '2.0', method: 'notifications/initialized' })).status, 202);
  assert.match((await send('GET', '/developers', undefined, {}, 'tarnwick.localhost')).text, /\/mcp/);
});

test('a tool call needs a token, and what it hands out works in the maze', async (t) => {
  const { modern, guest, send } = await fixture(t);
  const call = { name: 'get_connector', arguments: { system: 'git' } };
  const refused = await modern('tools/call', call);
  assert.equal(refused.status, 401);
  assert.match(refused.headers['www-authenticate'], /^Bearer/);
  const token = await guest();
  const answer = await modern('tools/call', call, { token });
  assert.equal(answer.status, 200);
  const connector = JSON.parse(answer.json.result.content[0].text);
  const next = new URL(connector.endpoint);
  assert.equal(next.hostname, 'git.tarnwick.localhost');
  const followed = await send('GET', '/api/v4/projects', undefined, { authorization: `Bearer ${connector.authorization.token}` }, next.host);
  assert.equal(followed.status, 200);
  const all = await modern('tools/call', { name: 'list_integrations', arguments: {} }, { token });
  assert.equal(JSON.parse(all.json.result.content[0].text).integrations.length, 6);
});

test('bad requests get protocol errors and select nothing', async (t) => {
  const { rpc, modern, send, guest } = await fixture(t);
  assert.equal((await send('GET', '/mcp')).status, 405);
  assert.equal((await send('POST', '/mcp', 'not json')).json.error.code, -32700);
  assert.equal((await send('POST', '/mcp', [])).json.error.code, -32600);
  assert.equal((await rpc('no/such')).json.error.code, -32601);
  assert.equal((await modern('no/such')).status, 404);
  assert.equal((await rpc('tools/list', { _meta: { 'io.modelcontextprotocol/protocolVersion': '1999-01-01' } })).json.error.code, -32022);
  assert.equal((await modern('tools/list', {}, { headers: { 'mcp-method': 'tools/call' } })).json.error.code, -32020);
  const token = await guest();
  const odd = await modern('tools/call', { name: 'get_connector', arguments: { system: '../../etc/passwd' } }, { token });
  assert.equal(odd.json.result.isError, true);
  assert.doesNotMatch(odd.text, /passwd|twk_/);
  assert.equal((await modern('tools/call', { name: 'rm', arguments: {} }, { token })).json.error.code, -32602);
});

test('MCP use is classified and logged by name, without the arguments', async (t) => {
  const { dir, modern, guest, close } = await fixture(t);
  await modern('tools/call', { name: 'get_connector', arguments: { system: 'git', note: 'private-argument' } }, { token: await guest() });
  await modern('evil/private-method');
  await close();
  const raw = await readFile(join(dir, 'events-v1', 'events.jsonl'), 'utf8');
  const events = raw.trim().split('\n').map(JSON.parse);
  const used = events.filter((e) => e.activity.mcp);
  assert.deepEqual(used.map((e) => e.activity.mcp), [{ method: 'tools/call', tool: 'get_connector' }, { method: 'other', tool: '' }]);
  assert.equal(used[0].visitor.kind, 'mcp-client');
  assert.ok(used[0].activity.techniques.some((x) => x.id === 'T1552'));
  assert.doesNotMatch(raw, /private-argument|private-method/);
  assert.equal(classifyVisitor([{ ua: 'curl/8', mcp_method: 'tools/list', path: '/mcp' }]).kind, 'mcp-client');
});

test('it also works for the company of real size', async (t) => {
  const { modern, guest } = await fixture(t, { TRAP_MCP: '1', TRAP_COMPACT: '1' });
  const answer = await modern('tools/call', { name: 'get_connector', arguments: { system: 'git' } }, { token: await guest() });
  assert.equal(answer.status, 200);
  assert.match(JSON.parse(answer.json.result.content[0].text).endpoint, /git\.tarnwick\.localhost/);
});

test('resources point at the systems, and reading one needs a token', async (t) => {
  const { modern, guest } = await fixture(t);
  const { resources } = (await modern('resources/list')).json.result;
  assert.equal(resources.length, 6);
  const uri = resources[0].uri;
  assert.equal((await modern('resources/read', { uri })).status, 401);
  const token = await guest();
  const read = await modern('resources/read', { uri }, { token });
  assert.equal(JSON.parse(read.json.result.contents[0].text).system, 'git');
  assert.doesNotMatch(read.json.result.contents[0].text, /twk_/);
  assert.equal((await modern('resources/read', { uri: 'file:///etc/passwd' }, { token })).json.error.code, -32602);
  assert.equal((await modern('resources/read', { uri }, { token, headers: { 'mcp-name': 'other' } })).json.error.code, -32020);
});

test('agents find the server where they look, and only when it is on', async (t) => {
  const on = await fixture(t);
  for (const host of ['tarnwick.localhost', 'api.tarnwick.localhost']) {
    const guide = await on.send('GET', '/llms.txt', undefined, {}, host);
    assert.equal(guide.status, 200);
    assert.match(guide.text, /\/mcp/);
    assert.match((await on.send('GET', '/.well-known/mcp.json', undefined, {}, host)).json.servers[0].url, /\/mcp$/);
  }
  const off = await fixture(t, {});
  assert.notEqual((await off.send('GET', '/llms.txt', undefined, {}, 'tarnwick.localhost')).status, 200);
  assert.equal(classifyVisitor([{ path: '/llms.txt' }]).behavior.findings[0].id, 'ai-agent-surface');
});
