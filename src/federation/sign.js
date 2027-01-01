import { createHmac, timingSafeEqual } from 'node:crypto';
export function signBatch(events,secret){const body=JSON.stringify({schema:'trapman.batch/v1',events});const signature=createHmac('sha256',secret).update(body).digest('hex');return {body,signature};}
export function verifyBatch(batch,secret){if(!batch||typeof batch.body!=='string'||typeof batch.signature!=='string')return false;const expected=createHmac('sha256',secret).update(batch.body).digest('hex');const a=Buffer.from(expected,'hex'),b=Buffer.from(batch.signature,'hex');return a.length===b.length&&timingSafeEqual(a,b);}
