import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { test } from 'node:test';
import { setImmediate } from 'node:timers/promises';
import { runInNewContext } from 'node:vm';
import { Origins } from '../src/origin.js';
import { Telemetry } from '../src/telemetry.js';

class Element {
  children = [];
  attributes = new Map();
  get options() { return this.children; }
  append(...children) { this.children.push(...children); }
  appendChild(child) { this.append(child); return child; }
  replaceChildren(...children) { this.children = children; }
  getAttribute(name) { return this.attributes.get(name); }
  setAttribute(name, value) { this.attributes.set(name, value); }
}

test('only the latest refresh can update the dashboard', async () => {
  const telemetry = new Telemetry({ dir: null, maxLogBytes: 0, origins: new Origins() });
  await telemetry.startRun({ name: 'Latest run' });
  const elements = new Map(), pending = [];
  let reloads = 0;
  const get = (id) => {
    if (!elements.has(id)) elements.set(id, new Element());
    return elements.get(id);
  };
  const code = await readFile(new URL('../src/dashboard.client.js', import.meta.url), 'utf8');
  runInNewContext(code, {
    document: { getElementById: get, createElement: () => new Element() },
    AbortSignal, networkMap: { async update() {} }, setInterval() {},
    location: { reload() { reloads++; } },
    // The incidents are read once, on their own: they are no part of the refresh.
    fetch: (url) => url === '/api/incidents' ? Promise.resolve({ ok: true, json: async () => [] })
      : new Promise((resolve, reject) => pending.push({ url, resolve, reject })),
  }, { filename: 'dashboard.client.js' });

  const take = (url) => {
    const request = pending.shift();
    assert.equal(request?.url, url);
    return request;
  };
  const reply = async (request, count) => {
    const data = telemetry.overview('all');
    data.totals.requests = count;
    request.resolve({ ok: true, status: 200, json: async () => ({
      ...data, domain: 'fixture.invalid', company: 'Fixture Freight', capture: null,
      adapt: { on: false, opened: [], leads: [] },
    }) });
    await setImmediate();
  };
  const state = get('state');
  const activeRun = '/api/overview?run=first';
  const timeout = Object.assign(new Error('fixture timeout'), { name: 'TimeoutError' });
  const clickTab = () => get('t0').onclick();
  await reply(take('/api/overview'), 1);

  clickTab();
  const previousRun = take('/api/overview');
  get('run').value = 'first';
  get('run').onchange();
  await reply(take(activeRun), 10);
  assert.match(state.textContent, /^Live, updated/);
  previousRun.reject(timeout);
  await setImmediate();
  assert.match(state.textContent, /^Live, updated/, 'a timeout from the previous run stays hidden');

  clickTab();
  const previousCount = take(activeRun);
  clickTab();
  await reply(take(activeRun), 210);
  await reply(previousCount, 10);
  assert.equal(get('tiles').children[4].children[0].textContent, '210');

  clickTab();
  const previousAuth = take(activeRun);
  clickTab();
  await reply(take(activeRun), 210);
  previousAuth.resolve({ ok: false, status: 401 });
  await setImmediate();
  assert.equal(reloads, 0, 'an obsolete response does not trigger a sign-in');

  clickTab();
  take(activeRun).reject(timeout);
  await setImmediate();
  assert.equal(state.textContent, 'Connection lost: no answer in 15 seconds');
  clickTab();
  take(activeRun).resolve({ ok: false, status: 401 });
  await setImmediate();
  assert.equal(reloads, 1);
});
