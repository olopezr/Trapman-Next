import { createHmac, randomUUID } from 'node:crypto';
import { chmod, mkdir, readFile, rename, rm, writeFile } from 'node:fs/promises';
import { dirname } from 'node:path';
import { isIP } from 'node:net';

export class SensorCorrelator {
  constructor({ secret, file = null, ttlMs = 30 * 86400_000, maxKeys = 50_000, now = Date.now } = {}) {
    if (typeof secret !== 'string' || Buffer.byteLength(secret) < 32) throw new Error('correlation secret must contain at least 32 bytes');
    this.secret = String(secret);
    this.file = file;
    this.ttlMs = ttlMs;
    this.maxKeys = maxKeys;
    this.now = now;
    this.entries = new Map();
    this.lock = Promise.resolve();
  }

  static async open(options = {}) {
    const correlator = new SensorCorrelator(options);
    if (correlator.file) {
      await mkdir(dirname(correlator.file), { recursive: true, mode: 0o700 });
      await chmod(dirname(correlator.file), 0o700);
      try {
        const saved = JSON.parse(await readFile(correlator.file, 'utf8'));
        if (!saved || saved.version !== 1 || !Array.isArray(saved.entries) || saved.entries.some((pair) => !Array.isArray(pair) || typeof pair[0] !== 'string' || !pair[1] || !Number.isFinite(pair[1].last_seen) || !Array.isArray(pair[1].sensors))) throw new Error('invalid correlation-state schema');
        for (const [key, value] of saved.entries) {
          correlator.entries.set(key, {
            first_seen: Number(value.first_seen) || value.last_seen,
            last_seen: value.last_seen,
            sensors: [...new Set(value.sensors.filter((x) => typeof x === 'string'))].slice(-64)
          });
        }
        await chmod(correlator.file, 0o600);
      } catch (error) {
        if (error.code !== 'ENOENT') throw new Error('sensor correlation state is unreadable; refusing startup', { cause: error });
      }
    }
    correlator.expire();
    return correlator;
  }

  fingerprint(ip) {
    return createHmac('sha256', this.secret).update(String(ip)).digest('hex').slice(0, 32);
  }

  expire() {
    const cutoff = this.now() - this.ttlMs;
    for (const [key, value] of this.entries) if (value.last_seen < cutoff) this.entries.delete(key);
    while (this.entries.size > this.maxKeys) this.entries.delete(this.entries.keys().next().value);
  }

  observe(event) {
    const ip = String(event?.source?.ip || '').trim();
    if (!ip || ip.length > 64 || !isIP(ip)) return null;
    const key = this.fingerprint(ip);
    const parsedAt = Date.parse(event.occurred_at || '');
    const at = Number.isFinite(parsedAt) ? parsedAt : this.now();
    const sensor = String(event.sensor_id || 'unknown').slice(0, 80);
    let entry = this.entries.get(key);
    if (!entry) {
      entry = { first_seen: at, last_seen: at, sensors: [] };
      this.entries.set(key, entry);
    }
    entry.first_seen = Math.min(entry.first_seen, at);
    entry.last_seen = Math.max(entry.last_seen, at);
    if (!entry.sensors.includes(sensor)) entry.sensors.push(sensor);
    if (entry.sensors.length > 64) entry.sensors.shift();
    this.entries.delete(key);
    this.entries.set(key, entry);
    this.expire();
    return {
      group_id: 'corr-' + key,
      sensor_count: entry.sensors.length,
      first_seen: new Date(entry.first_seen).toISOString(),
      last_seen: new Date(entry.last_seen).toISOString()
    };
  }

  async save() {
    if (!this.file) return;
    const task = this.lock.then(async () => {
      this.expire();
      const temp = this.file + '.' + randomUUID() + '.tmp';
      try {
        await writeFile(temp, JSON.stringify({ version: 1, entries: [...this.entries] }), { mode: 0o600 });
        await chmod(temp, 0o600);
        await rename(temp, this.file);
      } catch (error) {
        await rm(temp, { force: true }).catch(() => {});
        throw error;
      }
    });
    this.lock = task.catch(() => {});
    return task;
  }

  stats() { this.expire(); return { groups: this.entries.size, ttlMs: this.ttlMs, durable: !!this.file }; }
}
