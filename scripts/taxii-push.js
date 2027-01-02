import { readFile } from 'node:fs/promises';
import { buildStixBundle } from '../src/intel/stix.js';
import { parseEvent } from '../src/events/cursor.js';

const source = process.argv[2];
const endpoint = process.env.TRAP_TAXII_COLLECTION_URL;
const token = process.env.TRAP_TAXII_TOKEN;
const scheme = process.env.TRAP_TAXII_AUTH_SCHEME || 'Bearer';
if (!source || !endpoint || !token) {
  console.error('usage: TRAP_TAXII_COLLECTION_URL=https://.../collections/<id>/objects/ TRAP_TAXII_TOKEN=... npm run taxii-push -- <events.jsonl>');
  process.exit(2);
}
const url = new URL(endpoint);
if (url.protocol !== 'https:' && !['localhost', '127.0.0.1', '::1'].includes(url.hostname)) {
  console.error('TAXII endpoint must use HTTPS except on loopback');
  process.exit(2);
}
const collectionPath = url.pathname.replace(/\/collections\/[^/]+\/objects\/?$/, '');
if (collectionPath === url.pathname) {
  console.error('TAXII URL must end in /collections/{collection-id}/objects/');
  process.exit(2);
}

const text = await readFile(source, 'utf8');
const events = text.split('\n').map(parseEvent).filter(Boolean);
const bundle = buildStixBundle(events);
const response = await fetch(url, {
  method: 'POST',
  headers: {
    authorization: scheme.toLowerCase() === 'none' ? token : scheme + ' ' + token,
    accept: 'application/taxii+json;version=2.1',
    'content-type': 'application/taxii+json;version=2.1',
    'user-agent': 'Trapman-Next/1.1.0'
  },
  body: JSON.stringify({ objects: bundle.objects }),
  signal: AbortSignal.timeout(30_000)
});
const body = await response.text();
if (!response.ok) throw new Error('TAXII server returned HTTP ' + response.status + ': ' + body.slice(0, 500));
let status;
try { status = JSON.parse(body); }
catch { throw new Error('TAXII 2.1 server did not return a valid status resource'); }

const statusUrl = new URL(collectionPath + '/status/' + encodeURIComponent(status.id) + '/', url.origin);
for (let attempt = 0; status.status === 'pending' && attempt < 30; attempt++) {
  await new Promise((resolve) => setTimeout(resolve, 2000));
  const checked = await fetch(statusUrl, {
    headers: {
      authorization: scheme.toLowerCase() === 'none' ? token : scheme + ' ' + token,
      accept: 'application/taxii+json;version=2.1',
      'user-agent': 'Trapman-Next/1.1.0'
    },
    signal: AbortSignal.timeout(15_000)
  });
  const reply = await checked.text();
  if (!checked.ok) throw new Error('TAXII status query returned HTTP ' + checked.status + ': ' + reply.slice(0, 500));
  status = JSON.parse(reply);
}
if (status.status === 'pending') throw new Error('TAXII collection is still processing after 60 seconds; status id: ' + status.id);
if (Number(status.failure_count || 0) > 0) {
  throw new Error('TAXII collection rejected ' + status.failure_count + ' STIX objects: ' + JSON.stringify(status.failures || []).slice(0, 1000));
}
console.log('Submitted ' + bundle.objects.length + ' STIX objects to TAXII 2.1; status=' + status.status + '.');
