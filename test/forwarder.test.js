import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { readFileSync } from 'node:fs';
import { appendFile, mkdtemp, rename, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { setTimeout as sleep } from 'node:timers/promises';
import { fileURLToPath } from 'node:url';
import { createCollector } from '../src/federation/collector.js';
import { parseEvent } from '../src/events/cursor.js';

const secret = 'k'.repeat(32), root = fileURLToPath(new URL('..', import.meta.url));
const line = (id, extra = {}) => JSON.stringify({ schema: 'trapman.event/v1', id, sensor_id: 'local', ...extra }) + '\n';

async function until(check) {
  for (let i = 0; i < 100 && !check(); i++) await sleep(100);
  assert.ok(check(), 'nothing arrived in time');
}

test('only whole events are events', () => {
  assert.equal(parseEvent(line('a')).id, 'a');
  for (const bad of ['{"id":"a', '[1]', 'null', '7']) assert.equal(parseEvent(bad), null);
});

test('the federation forwarder skips a broken line and does not resend after the spool dropped old events', { timeout: 30_000 }, async (t) => {
  const dir = await mkdtemp(join(tmpdir(), 'trapman-forward-'));
  const source = join(dir, 'events.jsonl'), got = [];
  const server = createCollector({ secret, onBatch: (events) => got.push(...events.map((e) => e.id)) });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  // Large events, so that one batch of all of them would be over the limit of the collector.
  const big = { pad: 'x'.repeat(300_000) };
  await writeFile(source, line('e1') + '{"id":"cut off\n' + line('x', { sensor_id: 'before-rename' }) + line('e2', big) + line('e3', big) + line('e4', big) + line('e5', big));
  const child = spawn(process.execPath, ['scripts/federation-forwarder.js'], {
    cwd: root, stdio: 'ignore',
    env: { PATH: process.env.PATH, TRAP_FEDERATION_URL: `http://127.0.0.1:${server.address().port}/v1/batches`, TRAP_FEDERATION_SECRET: secret, TRAP_FEDERATION_SOURCE: source, TRAP_FEDERATION_STATE: join(dir, 'state', 'cursor'), TRAP_FEDERATION_INTERVAL_MS: '250' }
  });
  t.after(async () => { child.kill(); server.close(); await rm(dir, { recursive: true, force: true }); });
  await until(() => got.length === 5);
  // The spool rewrites the file without its oldest events, then goes on appending.
  await writeFile(`${source}.tmp`, line('e4', big) + line('e5', big));
  await rename(`${source}.tmp`, source);
  await appendFile(source, line('e6'));
  await until(() => got.includes('e6'));
  await sleep(600);
  assert.deepEqual(got, ['e1', 'e2', 'e3', 'e4', 'e5', 'e6']);
});

test('the SIEM forwarder starts, skips a broken line and does not resend', { timeout: 30_000 }, async (t) => {
  const dir = await mkdtemp(join(tmpdir(), 'trapman-siem-'));
  const source = join(dir, 'events.jsonl'), out = join(dir, 'wazuh.jsonl');
  await writeFile(source, line('s1') + '{"id":"cut off\n' + line('s2') + line('s3'));
  const child = spawn(process.execPath, ['scripts/siem-forwarder.js'], {
    cwd: root, stdio: 'ignore',
    env: { PATH: process.env.PATH, TRAP_SIEM_FORMAT: 'wazuh-jsonl', TRAP_SIEM_SOURCE: source, TRAP_SIEM_STATE: join(dir, 'state', 'cursor'), TRAP_WAZUH_FILE: out, TRAP_SIEM_INTERVAL_MS: '250' }
  });
  t.after(async () => { child.kill(); await rm(dir, { recursive: true, force: true }); });
  const sent = () => { try { return readFileSync(out, 'utf8').split('\n').filter(Boolean).length; } catch { return 0; } };
  await until(() => sent() === 3);
  await writeFile(`${source}.tmp`, line('s2') + line('s3'));
  await rename(`${source}.tmp`, source);
  await appendFile(source, line('s4'));
  await until(() => sent() >= 4);
  await sleep(600);
  assert.equal(sent(), 4);
});
