import { test } from 'node:test';
import assert from 'node:assert/strict';
import { loadConfig } from '../src/config.js';

test('a switch is 1 or off, and anything else is refused instead of ignored', () => {
  const names = { TRAP_TRUST_PROXY: 'trustProxy', TRAP_CAPTURE: 'capture', TRAP_ADAPT: 'adapt', TRAP_COMPACT: 'compact', TRAP_FIREWALL: 'firewall' };
  for (const [name, key] of Object.entries(names)) {
    assert.equal(loadConfig({ [name]: '1' })[key], true, name);
    for (const off of [undefined, '', '0', 'false', 'no', 'off', 'False']) assert.equal(loadConfig({ [name]: off })[key], false, `${name}=${off}`);
    for (const wrong of ['true', 'yes', 'on', '2', ' 1']) assert.throws(() => loadConfig({ [name]: wrong }), new RegExp(`${name} must be 1`), `${name}=${wrong}`);
  }
});

test('the epoch is a day that exists, and is not moved to another one', () => {
  assert.equal(loadConfig({ TRAP_EPOCH: '2028-02-29' }).epoch, '2028-02-29');
  for (const wrong of ['2026-02-30', '2027-02-29', '2026-04-31', '2026-13-01', '02/30/2026', 'Dec 20 2026']) assert.throws(() => loadConfig({ TRAP_EPOCH: wrong }), /TRAP_EPOCH/, wrong);
});

test('the domain is a name a resolver will take, label by label', () => {
  assert.equal(loadConfig({ TRAP_DOMAIN: 'Example.COM' }).domain, 'example.com');
  assert.equal(loadConfig({ TRAP_DOMAIN: `${'a'.repeat(63)}.example.com` }).domain.length, 75);
  for (const wrong of ['-bad.example.com', 'bad-.example.com', `${'a'.repeat(64)}.example.com`, `${'a'.repeat(63)}.${'b'.repeat(63)}.${'c'.repeat(63)}.${'d'.repeat(63)}.com`, 'localhost', 'a..example.com']) {
    assert.throws(() => loadConfig({ TRAP_DOMAIN: wrong }), /TRAP_DOMAIN/, wrong);
  }
});

test('ports and the request count are whole numbers, a rate may be a fraction', () => {
  for (const name of ['TRAP_PORT', 'TRAP_PUBLIC_PORT', 'DASH_PORT', 'TRAP_MAX_ACTIVE']) assert.throws(() => loadConfig({ [name]: '10.5' }), new RegExp(name), name);
  assert.equal(loadConfig({ TRAP_RATE: '0.5' }).rate, 0.5);
});
