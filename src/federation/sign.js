import { createHmac, timingSafeEqual, randomUUID } from 'node:crypto';

export function signBatch(events, secret, sensorId) {
  if (!Array.isArray(events) || events.length < 1 || events.length > 1000) throw new Error('federation batch must contain 1-1000 events');
  if (typeof secret !== 'string' || Buffer.byteLength(secret) < 32) throw new Error('federation HMAC secret must contain at least 32 bytes');
  const id = String(sensorId || events.find((event) => event?.sensor_id)?.sensor_id || 'local').slice(0, 80);
  if (!/^[a-zA-Z0-9._-]{1,80}$/.test(id)) throw new Error('invalid federation sensor id');
  const body = JSON.stringify({
    schema: 'trapman.batch/v1',
    batch_id: randomUUID(),
    issued_at: new Date().toISOString(),
    sensor_id: id,
    events
  });
  const signature = createHmac('sha256', secret).update(body).digest('hex');
  return { body, signature };
}

export function verifyBatch(batch, secret) {
  if (!batch || typeof batch.body !== 'string' || typeof batch.signature !== 'string' ||
      typeof secret !== 'string' || Buffer.byteLength(secret) < 32 || !/^[a-f0-9]{64}$/i.test(batch.signature)) return false;
  const expected = createHmac('sha256', secret).update(batch.body).digest('hex');
  const actual = Buffer.from(batch.signature, 'hex');
  const wanted = Buffer.from(expected, 'hex');
  return actual.length === wanted.length && timingSafeEqual(actual, wanted);
}
