import http from 'node:http';
import { verifyBatch } from './sign.js';
import { ReplayStore } from './replay-store.js';

export function createCollector({ secret = null, keys = null, onBatch = () => {}, replayStore = new ReplayStore(), maxBytes = 1024 * 1024, maxEvents = 1000, now = Date.now } = {}) {
  const sensorKeys = keys && typeof keys === 'object' && !Array.isArray(keys) ? keys : null;
  if ((!secret || typeof secret !== 'string' || Buffer.byteLength(secret) < 32) && (!sensorKeys || !Object.keys(sensorKeys).length)) {
    throw new Error('collector secret or per-sensor key map with at least 32-byte secrets is required');
  }
  if (sensorKeys && Object.entries(sensorKeys).some(([id, value]) => !/^[a-zA-Z0-9._-]{1,80}$/.test(id) || typeof value !== 'string' || Buffer.byteLength(value) < 32)) {
    throw new Error('every federation sensor key must have a valid ID and at least 32 bytes');
  }
  if (secret !== null && secret !== undefined && (typeof secret !== 'string' || Buffer.byteLength(secret) < 32)) throw new Error('collector HMAC secret must contain at least 32 bytes');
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
      let batch;
      try { batch = JSON.parse(body); } catch { res.writeHead(400).end(); return; }
      if (!batch || typeof batch !== 'object' || Array.isArray(batch)) { res.writeHead(400).end(); return; }
      const sensorId = String(batch.sensor_id || '');
      if (batch.schema !== 'trapman.batch/v1' || !/^[a-zA-Z0-9._-]{1,80}$/.test(sensorId)) {
        res.writeHead(400).end(); return;
      }
      const sensorSecret = sensorKeys ? sensorKeys[sensorId] : secret;
      const signature = String(req.headers['x-trap-signature'] || '');
      if (typeof sensorSecret !== 'string' || !verifyBatch({ body, signature }, sensorSecret)) {
        res.writeHead(401).end(); return;
      }

      const issued = Date.parse(batch.issued_at), age = now() - issued;
      if (!Array.isArray(batch.events) || batch.events.length < 1 || batch.events.length > maxEvents ||
          batch.events.some((event) => !event || typeof event !== 'object' || Array.isArray(event) ||
            (event.sensor_id && event.sensor_id !== sensorId)) ||
          typeof batch.batch_id !== 'string' || batch.batch_id.length < 1 || batch.batch_id.length > 128 ||
          !Number.isFinite(issued) || age > 300_000 || age < -60_000) {
        res.writeHead(400).end(); return;
      }

      let reserved;
      try { reserved = await replayStore.reserve(sensorId + ':' + batch.batch_id); }
      catch (error) { console.error('federation replay store failed:', error.message); res.writeHead(503).end(); return; }
      if (!reserved) { res.writeHead(409).end(); return; }
      try {
        await onBatch(batch.events, batch);
        res.writeHead(202, { 'Cache-Control': 'no-store' }).end();
      } catch (error) {
        await replayStore.release(sensorId + ':' + batch.batch_id).catch((releaseError) => console.error('federation replay release failed:', releaseError.message));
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
