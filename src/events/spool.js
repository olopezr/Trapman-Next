import { appendFile, chmod, mkdir, open, rename, rm, stat } from 'node:fs/promises';
import { join } from 'node:path';
import { randomUUID } from 'node:crypto';
import { endLine } from '../capture.js';

const parse = (line) => { try { return JSON.parse(line); } catch { return null; } };
const NEWLINE = Buffer.from('\n');
const CHUNK = 256 * 1024;
// A file that is full is trimmed below its limit, so the next events only have to be appended.
const LOW_WATER = 0.9;

// The lines of a file, a chunk at a time: the whole log is never in memory, and other
// requests are served between two chunks. A line is only valid until the next one is asked for.
async function* linesOf(handle) {
  const chunk = Buffer.alloc(CHUNK);
  let rest = Buffer.alloc(0);
  for (;;) {
    const { bytesRead } = await handle.read(chunk, 0, chunk.length, null);
    if (!bytesRead) break;
    const data = rest.length ? Buffer.concat([rest, chunk.subarray(0, bytesRead)]) : chunk.subarray(0, bytesRead);
    let from = 0;
    for (let end = data.indexOf(10); end >= 0; end = data.indexOf(10, from)) {
      yield { bytes: data.subarray(from, end), ended: true };
      from = end + 1;
    }
    rest = Buffer.from(data.subarray(from));
  }
  if (rest.length) yield { bytes: rest, ended: false };
}

export class EventSpool {
  constructor({ dir, maxBytes = 64 * 1024 * 1024, maxQueue = 4096, maxQueueBytes = 8 * 1024 * 1024, retentionDays = 30, pruneEveryMs = 60_000, now = Date.now } = {}) {
    this.dir = dir;
    this.file = join(dir, 'events.jsonl');
    this.maxBytes = maxBytes;
    this.maxQueue = maxQueue;
    this.maxQueueBytes = maxQueueBytes;
    this.retentionDays = retentionDays;
    this.maxAgeMs = retentionDays * 86400_000;
    // Expired events are removed in batches: the file is not rewritten for each one.
    this.slackMs = Math.min(3600_000, this.maxAgeMs / 100);
    this.oldest = Infinity;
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

  async pruneFile(room = this.maxBytes) {
    const now = this.now(), cutoff = now - this.maxAgeMs;
    if (this.lastPrunedAt !== null && this.bytes <= room) {
      if (now - this.lastPrunedAt < this.pruneEveryMs) return;
      // Nothing expired and nobody else touched the file: there is nothing to read.
      if (this.oldest >= cutoff - this.slackMs && await this.fileSize() === this.bytes) {
        this.lastPrunedAt = now;
        this.error = null;
        return;
      }
    }
    let source;
    try { source = await open(this.file, 'r'); }
    catch (error) {
      if (error.code !== 'ENOENT') throw error;
      this.bytes = 0;
      this.resetIntelligence();
      this.lastPrunedAt = now;
      return;
    }

    // First pass: which lines stay, and how large they are.
    const sizes = [];
    let total = 0, changed = false;
    try {
      for await (const { bytes, ended } of linesOf(source)) {
        const event = bytes.length ? parse(bytes.toString('utf8')) : null;
        const timestamp = Date.parse(event?.occurred_at || '');
        const size = !event || (Number.isFinite(timestamp) && timestamp < cutoff) ? 0 : bytes.length + 1;
        if (!size || !ended) changed = true;
        sizes.push(size);
        total += size;
      }
    } finally { await source.close(); }
    if (total > room) {
      const target = Math.min(room, Math.floor(this.maxBytes * LOW_WATER));
      for (let i = 0; total > target && i < sizes.length; i++) { total -= sizes[i]; sizes[i] = 0; }
      changed = true;
    }

    // Second pass: count what stays, and write it out if anything goes.
    this.resetIntelligence();
    if (changed) await this.rewrite(sizes);
    else {
      source = await open(this.file, 'r');
      try { for await (const { bytes } of linesOf(source)) this.remember(parse(bytes.toString('utf8'))); }
      finally { await source.close(); }
      await chmod(this.file, 0o600);
    }

    this.bytes = total;
    this.lastPrunedAt = this.now();
    this.error = null;
  }

  async rewrite(sizes) {
    const temp = join(this.dir, '.events-' + randomUUID() + '.tmp');
    const source = await open(this.file, 'r');
    let target;
    try {
      target = await open(temp, 'wx', 0o600);
      let parts = [], held = 0, index = 0;
      const flush = async () => { if (held) await target.writeFile(Buffer.concat(parts)); parts = []; held = 0; };
      for await (const { bytes } of linesOf(source)) {
        if (!sizes[index++]) continue;
        this.remember(parse(bytes.toString('utf8')));
        parts.push(Buffer.from(bytes), NEWLINE);
        held += bytes.length + 1;
        if (held >= CHUNK) await flush();
      }
      await flush();
      await target.close();
      await chmod(temp, 0o600);
      await rename(temp, this.file);
    } catch (error) {
      await target?.close().catch(() => {});
      await rm(temp, { force: true }).catch(() => {});
      // The counts are of a file that was not written: read it again next time.
      this.lastPrunedAt = null;
      throw error;
    } finally { await source.close(); }
  }

  async fileSize() {
    try { return (await stat(this.file)).size; }
    catch (error) { if (error.code === 'ENOENT') return 0; throw error; }
  }

  resetIntelligence() { this.retainedEvents = 0; this.oldest = Infinity; this.intelligence = { honeytokens: 0, visitors: new Map(), techniques: new Map(), confidence: { count: 0, total: 0, buckets: [0, 0, 0, 0] } }; }

  remember(event) {
    if (!event || typeof event !== 'object') return;
    const timestamp = Date.parse(event.occurred_at || '');
    if (timestamp < this.oldest) this.oldest = timestamp;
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
