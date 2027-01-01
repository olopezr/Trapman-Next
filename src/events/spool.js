import { appendFile, chmod, mkdir, readFile, rename, rm, writeFile } from 'node:fs/promises';
import { join } from 'node:path';
import { randomUUID } from 'node:crypto';
import { endLine } from '../capture.js';

const parse = (line) => { try { return JSON.parse(line); } catch { return null; } };

export class EventSpool {
  constructor({ dir, maxBytes = 64 * 1024 * 1024, maxQueue = 4096, maxQueueBytes = 8 * 1024 * 1024, retentionDays = 30, pruneEveryMs = 60_000, now = Date.now } = {}) {
    this.dir = dir;
    this.file = join(dir, 'events.jsonl');
    this.maxBytes = maxBytes;
    this.maxQueue = maxQueue;
    this.maxQueueBytes = maxQueueBytes;
    this.retentionDays = retentionDays;
    this.maxAgeMs = retentionDays * 86400_000;
    this.pruneEveryMs = pruneEveryMs;
    this.now = now;
    this.queue = [];
    this.queuedBytes = 0;
    this.bytes = 0;
    this.dropped = 0;
    this.retainedEvents = 0;
    this.lastPrunedAt = null;
    this.error = null;
    this.timer = null;
    this.writing = null;
    this.lock = Promise.resolve();
    this.intelligence = { honeytokens: 0, visitors: new Map(), techniques: new Map(), confidence: { count: 0, total: 0, buckets: [0, 0, 0, 0] } };
  }

  exclusive(task) {
    const next = this.lock.then(task, task);
    this.lock = next.catch(() => {});
    return next;
  }

  async load() {
    await mkdir(this.dir, { recursive: true, mode: 0o700 });
    await chmod(this.dir, 0o700);
    try {
      await chmod(this.file, 0o600);
      await endLine(this.file);
    } catch (error) {
      if (error.code !== 'ENOENT') throw error;
    }
    await this.exclusive(() => this.pruneFile());
    return this;
  }

  start() {
    if (this.timer) return;
    this.timer = setInterval(() => this.prune().catch((error) => { this.error = error.message; }), this.pruneEveryMs).unref();
  }

  push(event) {
    const line = JSON.stringify(event) + '\n';
    const size = Buffer.byteLength(line);
    if (this.queue.length >= this.maxQueue || this.queuedBytes + size > this.maxQueueBytes || size > this.maxBytes) {
      this.dropped++;
      if (!this.writing) this.prune().catch((error) => { this.error = error.message; });
      return false;
    }
    this.queue.push(line);
    this.queuedBytes += size;
    this.drain();
    return true;
  }

  drain() {
    if (this.writing) return this.writing;
    const task = this.exclusive(async () => {
      while (this.queue.length) {
        const batchLines = [];
        let size = 0;
        while (this.queue.length && batchLines.length < 128) {
          const nextSize = Buffer.byteLength(this.queue[0]);
          if (batchLines.length && size + nextSize > this.maxBytes) break;
          if (nextSize > this.maxBytes) {
            this.queue.shift();
            this.queuedBytes -= nextSize;
            this.dropped++;
            continue;
          }
          batchLines.push(this.queue.shift());
          size += nextSize;
          if (size >= this.maxBytes) break;
        }
        if (!batchLines.length) continue;
        const batch = batchLines.join('');
        this.queuedBytes -= size;
        if (size > this.maxBytes) { this.dropped += batchLines.length; continue; }

        try {
          await this.pruneFile(Math.max(0, this.maxBytes - size));
          if (this.bytes + size > this.maxBytes) {
            this.dropped += batchLines.length;
            continue;
          }
          await appendFile(this.file, batch, { mode: 0o600 });
          await chmod(this.file, 0o600);
          this.bytes += size;
          for (const line of batchLines) this.remember(parse(line));
        } catch (error) {
          this.dropped += batchLines.length;
          this.error = error.message;
        }
      }
    });
    this.writing = task.finally(() => {
      this.writing = null;
      if (this.queue.length) this.drain();
    });
    return this.writing;
  }

  async pruneFile(maxBytes = this.maxBytes) {
    if (this.lastPrunedAt !== null && this.bytes <= maxBytes && this.now() - this.lastPrunedAt < this.pruneEveryMs) return;
    let source;
    try { source = await readFile(this.file, 'utf8'); }
    catch (error) {
      if (error.code === 'ENOENT') { this.bytes = 0; this.retainedEvents = 0; this.resetIntelligence(); return; }
      throw error;
    }

    const cutoff = this.now() - this.maxAgeMs;
    const kept = [];
    let total = 0;
    for (const line of source.split('\n')) {
      if (!line) continue;
      const event = parse(line);
      if (!event) continue;
      const timestamp = Date.parse(event.occurred_at || '');
      if (Number.isFinite(timestamp) && timestamp < cutoff) continue;
      const bytes = Buffer.byteLength(line) + 1;
      kept.push({ line, event, bytes });
      total += bytes;
    }
    let firstKept = 0;
    while (total > maxBytes && firstKept < kept.length) total -= kept[firstKept++].bytes;
    const retained = kept.slice(firstKept);

    const output = retained.map((item) => item.line).join('\n') + (retained.length ? '\n' : '');
    if (output !== source) {
      const temp = join(this.dir, '.events-' + randomUUID() + '.tmp');
      try {
        await writeFile(temp, output, { mode: 0o600 });
        await chmod(temp, 0o600);
        await rename(temp, this.file);
      } catch (error) {
        await rm(temp, { force: true }).catch(() => {});
        throw error;
      }
    } else {
      try { await chmod(this.file, 0o600); } catch (error) { if (error.code !== 'ENOENT') throw error; }
    }

    this.bytes = Buffer.byteLength(output);
    this.retainedEvents = 0;
    this.resetIntelligence();
    for (const item of retained) this.remember(item.event);
    this.lastPrunedAt = this.now();
    this.error = null;
  }

  resetIntelligence() { this.intelligence = { honeytokens: 0, visitors: new Map(), techniques: new Map(), confidence: { count: 0, total: 0, buckets: [0, 0, 0, 0] } }; }

  remember(event) {
    if (!event || typeof event !== 'object') return;
    const activity = event.activity || {};
    if (activity.honeytoken_scope) this.intelligence.honeytokens++;
    if (event.visitor?.kind) this.intelligence.visitors.set(event.visitor.kind, (this.intelligence.visitors.get(event.visitor.kind) || 0) + 1);
    const confidence = event.visitor?.confidence;
    if (typeof confidence === 'number' && Number.isFinite(confidence) && confidence >= 0 && confidence <= 1) {
      const summary = this.intelligence.confidence;
      summary.count++;
      summary.total += confidence;
      summary.buckets[confidence < 0.4 ? 0 : confidence < 0.6 ? 1 : confidence < 0.8 ? 2 : 3]++;
    }
    for (const technique of activity.techniques || []) {
      const id = String(technique?.id || '');
      if (!id) continue;
      const current = this.intelligence.techniques.get(id) || { id, name: String(technique.name || id), count: 0 };
      current.count++;
      this.intelligence.techniques.set(id, current);
    }
    this.retainedEvents++;
  }

  async prune() { return this.exclusive(() => this.pruneFile()); }

  stats() {
    return {
      bytes: this.bytes, queued: this.queue.length, queuedBytes: this.queuedBytes,
      dropped: this.dropped, retainedEvents: this.retainedEvents, maxBytes: this.maxBytes,
      retentionDays: this.retentionDays, lastPrunedAt: this.lastPrunedAt, error: this.error,
      intelligence: {
        honeytokens: this.intelligence.honeytokens,
        confidence: { samples: this.intelligence.confidence.count, average: this.intelligence.confidence.count ? this.intelligence.confidence.total / this.intelligence.confidence.count : null, buckets: this.intelligence.confidence.buckets.map((count, index) => ({ range: ['0–39%', '40–59%', '60–79%', '80–100%'][index], count })) },
        visitors: [...this.intelligence.visitors].map(([name, count]) => ({ name, count })).sort((a, b) => b.count - a.count),
        techniques: [...this.intelligence.techniques.values()].sort((a, b) => b.count - a.count)
      }
    };
  }

  async close() {
    if (this.timer) clearInterval(this.timer);
    this.timer = null;
    if (this.writing) await this.writing;
    await this.prune();
  }
}
