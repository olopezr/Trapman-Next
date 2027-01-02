// npm run sim has to be started with the settings of the maze, or it knows no token.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { mkdtemp } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { promisify } from 'node:util';
import { loadConfig, loadSecret } from '../src/config.js';
import { startApp } from '../src/app.js';

const run = promisify(execFile), root = fileURLToPath(new URL('..', import.meta.url));

for (const maze of ['', '1']) test(`the sim says so when its settings differ from a maze with TRAP_COMPACT=${maze || '(empty)'}`, async () => {
  const dir = await mkdtemp(join(tmpdir(), 'trapman-'));
  const cfg = loadConfig({ TRAP_COMPACT: maze, TRAP_DATA_DIR: dir, TRAP_PORT: '0', DASH_PORT: '0', TRAP_DELAY_MS: '0', TRAP_RATE: '10000', TRAP_BURST: '100000' });
  const app = await startApp(cfg, loadSecret(cfg), { persist: false });
  const sim = async (compact) => (await run(process.execPath, ['scripts/sim.js', '300'], { cwd: root, env: { PATH: process.env.PATH, TRAP_COMPACT: compact, TRAP_DATA_DIR: dir, TRAP_PORT: String(app.port) } })).stdout;
  try {
    assert.match(await sim(maze ? '' : '1'), /settings probably differ/);
    const same = await sim(maze);
    assert.match(same, /the maze goes on at/);
    assert.doesNotMatch(same, /settings probably differ/);
  } finally { await app.close(); }
});
