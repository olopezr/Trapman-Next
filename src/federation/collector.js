import http from 'node:http';
import { verifyBatch } from './sign.js';
import { ReplayStore } from './replay-store.js';

export function createCollector({ secret, onBatch = () => {}, replayStore = new ReplayStore(), maxBytes = 1024 * 1024, maxEvents = 1000, now = Date.now } = {}) {
  if (!secret) throw new Error('collector secret is required');
  const server = http.createServer((req, res) => {
    if (req.method !== 'POST' || req.url !== '/v1/batches') { res.writeHead(404).end(); return; }
    let size = 0, parts = [], rejected = false;
    req.on('data', (chunk) => {
      if (rejected) return;
      size += chunk.length;
      if (size > maxBytes) { rejected = true; parts = []; res.writeHead(413).end(); }
      else parts.push(chunk);
    });
    req.on('end', async () => {
      if (rejected || res.writableEnded) return;
      const body = Buffer.concat(parts).toString('utf8');
      const signature = String(req.headers['x-trap-signature'] || '');
      if (!verifyBatch({ body, signature }, secret)) { res.writeHead(401).end(); return; }

      let batch;
      try { batch = JSON.parse(body); } catch { res.writeHead(400).end(); return; }
      const issued = Date.parse(batch.issued_at), age = now() - issued;
      if (batch.schema !== 'trapman.batch/v1' || !Array.isArray(batch.events) || batch.events.length > maxEvents ||
          batch.events.some((event) => !event || typeof event !== 'object' || Array.isArray(event)) ||
          typeof batch.batch_id !== 'string' || batch.batch_id.length > 128 ||
          !Number.isFinite(issued) || age > 300_000 || age < -60_000) {
        res.writeHead(400).end(); return;
      }

      let reserved;
      try { reserved = await replayStore.reserve(batch.batch_id); }
      catch (error) { console.error('federation replay store failed:', error.message); res.writeHead(503).end(); return; }
      if (!reserved) { res.writeHead(409).end(); return; }
      try {
        await onBatch(batch.events, batch);
        res.writeHead(202, { 'Cache-Control': 'no-store' }).end();
      } catch (error) {
        await replayStore.release(batch.batch_id).catch((releaseError) => console.error('federation replay release failed:', releaseError.message));
        console.error('federation batch persistence failed:', error.message);
        res.writeHead(500).end();
      }
    });
  });
  server.headersTimeout = 10_000;
  server.requestTimeout = 15_000;
  server.keepAliveTimeout = 5_000;
  return server;
}
