import { test } from 'node:test';
import assert from 'node:assert/strict';
import { techniquesOf } from '../src/learn.js';
import { loadConfig } from '../src/config.js';
import { startApp } from '../src/app.js';
import { request } from '../scripts/client.js';

const of = ({ path = '/search', query = '', body = '', ua = 'x' }) => techniquesOf({ method: 'GET', target: path + query, path, query, body, ua });
const HUNT = 'Secret file hunting';

test('the hunt for backups, keys and settings is recognised', () => {
  for (const path of ['/.env', '/.env.production', '/.git/config', '/.aws/credentials', '/id_rsa', '/db.sql', '/.DS_Store', '/.vscode/sftp.json', '/.kube/config', '/backup.zip', '/www.tar', '/site.tgz', '/dump.sql.gz', '/data/db.tar.gz', '/index.php.swp', '/index.php.save', '/web.config', '/appsettings.Production.json', '/docker-compose.yml', '/terraform.tfstate', '/server.pfx', '/id_ed25519', '/keys.kdbx', '/app.sqlite']) assert.ok(of({ path }).includes(HUNT), path);
});

test('and ordinary files are not', () => {
  for (const path of ['/', '/assets/app.js', '/fonts/a.woff2', '/robots.txt', '/news/12', '/favicon.ico', '/downloads/app-1.2.zip', '/builds/7/log.gz', '/environment', '/v1/keys', '/savings', '/zip', '/settings.json', '/.well-known/security.txt']) assert.ok(!of({ path }).includes(HUNT), path);
});

for (const TRAP_COMPACT of ['', '1']) test(`whoever follows the lists of the store is not hunting${TRAP_COMPACT && ', at real size'}`, async () => {
  const app = await startApp(loadConfig({ TRAP_PORT: '0', DASH_PORT: '0', TRAP_DELAY_MS: '0', TRAP_COMPACT }), 'test-secret-test-secret-test-secret', { persist: false });
  try {
    const w = app.world, headers = { authorization: `Bearer ${w.cred('store', w.hex(8, 'sid', '127.0.0.1'))}` }, get = async (path) => (await request(w.url('store', path), { port: app.port, headers })).text;
    const buckets = [...(await get('/')).matchAll(/<Name>([^<]+)/g)].map((m) => m[1]);
    assert.ok(buckets.length);
    for (const b of buckets) {
      const keys = [...(await get(`/${b}`)).matchAll(/<Key>([^<]+)/g)].map((m) => m[1]);
      assert.ok(keys.some((k) => k.endsWith('.sql.gz')) && keys.some((k) => k.endsWith('.tar.gz')), b);
      for (const k of keys.slice(0, 6)) await get(`/${b}/${k}`);
      for (const k of keys) assert.ok(!of({ path: `/${b}/${k}` }).includes(HUNT), k);
    }
    assert.ok(![...app.telemetry.sessions.values()].some((s) => s.techniques.has(HUNT)));
  } finally { await app.close(); }
});
