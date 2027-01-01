import { chmod, mkdir, readFile, rename, rm, writeFile } from 'node:fs/promises';
import { dirname } from 'node:path';
import { randomUUID } from 'node:crypto';

export class ReplayStore {
  constructor({ file = null, ttlMs = 300_000, maxEntries = 10_000, now = Date.now } = {}) {
    this.file = file;
    this.ttlMs = ttlMs;
    this.maxEntries = maxEntries;
    this.now = now;
    this.entries = new Map();
    this.lock = Promise.resolve();
  }

  static async open(options = {}) {
    const store = new ReplayStore(options);
    if (store.file) {
      await mkdir(dirname(store.file), { recursive: true, mode: 0o700 });
      await chmod(dirname(store.file), 0o700);
      try {
        const saved = JSON.parse(await readFile(store.file, 'utf8'));
        if (!saved || saved.version !== 1 || !Array.isArray(saved.entries) || saved.entries.some((pair) => !Array.isArray(pair) || typeof pair[0] !== 'string' || !Number.isFinite(pair[1]))) throw new Error('invalid replay-state schema');
        for (const pair of saved.entries) store.entries.set(pair[0], pair[1]);
        await chmod(store.file, 0o600);
      } catch (error) {
        if (error.code !== 'ENOENT') throw new Error('federation replay state is unreadable; refusing startup', { cause: error });
      }
    }
    store.expire();
    return store;
  }

  serialize(task) {
    const result = this.lock.then(task, task);
    this.lock = result.catch(() => {});
    return result;
  }

  expire() {
    const cutoff = this.now() - this.ttlMs;
    for (const [id, at] of this.entries) if (at < cutoff) this.entries.delete(id);
    while (this.entries.size > this.maxEntries) this.entries.delete(this.entries.keys().next().value);
  }

  async persist() {
    if (!this.file) return;
    const temp = this.file + '.' + randomUUID() + '.tmp';
    const content = JSON.stringify({ version: 1, entries: [...this.entries] });
    try {
      await writeFile(temp, content, { mode: 0o600 });
      await chmod(temp, 0o600);
      await rename(temp, this.file);
    } catch (error) {
      await rm(temp, { force: true }).catch(() => {});
      throw error;
    }
  }

  async reserve(id) {
    return this.serialize(async () => {
      this.expire();
      if (this.entries.has(id)) return false;
      this.entries.set(id, this.now());
      try { await this.persist(); }
      catch (error) { this.entries.delete(id); throw error; }
      return true;
    });
  }

  async release(id) {
    return this.serialize(async () => {
      const previous = this.entries.get(id);
      this.entries.delete(id);
      try { await this.persist(); }
      catch (error) { if (previous !== undefined) this.entries.set(id, previous); throw error; }
    });
  }

  stats() { this.expire(); return { entries: this.entries.size, ttlMs: this.ttlMs, durable: !!this.file }; }
}
