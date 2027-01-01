import { readFile } from 'node:fs/promises';
import { buildStixBundle } from '../src/intel/stix.js';

const source = process.argv[2];
const endpoint = process.env.TRAP_TAXII_COLLECTION_URL;
const token = process.env.TRAP_TAXII_TOKEN;
if (!source || !endpoint || !token) {
  console.error('usage: TRAP_TAXII_COLLECTION_URL=https://.../collections/<id>/objects/ TRAP_TAXII_TOKEN=... npm run taxii-push -- <events.jsonl>');
  process.exit(2);
}
const url = new URL(endpoint);
if (url.protocol !== 'https:' && !['localhost', '127.0.0.1', '::1'].includes(url.hostname)) {
  console.error('TAXII endpoint must use HTTPS except on loopback');
  process.exit(2);
}
const text = await readFile(source, 'utf8');
const events = text.split('\n').filter(Boolean).map((line) => JSON.parse(line));
const bundle = buildStixBundle(events);
const response = await fetch(url, {
  method: 'POST',
  headers: {
    authorization: 'Bearer ' + token,
    accept: 'application/taxii+json;version=2.1',
    'content-type': 'application/taxii+json;version=2.1'
  },
  body: JSON.stringify({ objects: bundle.objects }),
  signal: AbortSignal.timeout(30_000)
});
const body = await response.text();
if (!response.ok) throw new Error('TAXII server returned HTTP ' + response.status + ': ' + body.slice(0, 500));
const result = body ? JSON.parse(body) : {};
if (Number(result.failure_count || 0) > 0) throw new Error('TAXII collection rejected ' + result.failure_count + ' STIX objects');
console.log('Submitted ' + bundle.objects.length + ' STIX objects to TAXII 2.1.');
