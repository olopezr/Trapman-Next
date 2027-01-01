import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { spawnSync } from 'node:child_process';

async function runLab(lines) {
  const dir = await mkdtemp(join(tmpdir(), 'trapman-ai-lab-'));
  const file = join(dir, 'events.jsonl');
  try {
    await writeFile(file, lines.map((row) => JSON.stringify(row)).join('\n') + '\n');
    return spawnSync(process.execPath, ['scripts/ai-lab.js', file], { encoding: 'utf8' });
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
}

test('AI Lab rejects conflicting labels within one session', async () => {
  const result = await runLab([
    { sid: 'session-a', expected: 'bot', ua: 'curl/8.0', path: '/a', ts: 1 },
    { sid: 'session-a', expected: 'human', ua: 'curl/8.0', path: '/b', ts: 2 }
  ]);
  assert.notEqual(result.status, 0);
  assert.match(result.stderr, /conflicting expected labels for session "session-a": bot, human/);
  assert.equal(result.stdout, '');
});

test('AI Lab emits v3 reports in stable session-id order', async () => {
  const result = await runLab([
    { sid: 'z-session', expected: 'bot', ua: 'curl/8.0', path: '/z', ts: 1 },
    { sid: 'a-session', expected: 'human', ua: 'Mozilla/5.0', path: '/a', ts: 2 },
    { sid: 'a-session', ua: 'Mozilla/5.0', path: '/b', ts: 3 }
  ]);
  assert.equal(result.status, 0, result.stderr);
  const report = JSON.parse(result.stdout);
  assert.equal(report.schema, 'trapman.ai-lab/v3');
  assert.deepEqual(report.report.map((row) => row.sid), ['a-session', 'z-session']);
  assert.equal(report.metrics.labelled, 2);
  assert.equal(report.metrics.calibration.samples, 2);
});
