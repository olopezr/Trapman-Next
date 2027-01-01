import { toEcs, toCef } from './format.js';

const INDEX = /^[a-z0-9._-]{1,255}$/;
export const SIEM_FORMATS = Object.freeze(['ecs', 'cef', 'elastic-bulk', 'splunk-hec', 'sentinel-dcr', 'thehive-alert', 'misp-event', 'wazuh-jsonl']);

export function buildPayload(format, events, options = {}) {
  if (!Array.isArray(events) || !events.length) throw new Error('at least one event is required');
  if (format === 'ecs') {
    if (events.length !== 1) throw new Error('ecs mode sends one event per request');
    return JSON.stringify(toEcs(events[0]));
  }
  if (format === 'cef') {
    if (events.length !== 1) throw new Error('cef mode sends one event per request');
    return toCef(events[0]);
  }
  if (format === 'elastic-bulk') {
    const index = options.index || 'trapman-events';
    if (!INDEX.test(index) || index.startsWith('_')) throw new Error('invalid Elasticsearch index name');
    return events.map((event) => {
      const id = String(event.id || '').replace(/[^a-zA-Z0-9._:-]/g, '').slice(0, 128);
      const action = { index: { _index: index, ...(id ? { _id: id } : {}) } };
      return JSON.stringify(action) + '\n' + JSON.stringify(toEcs(event));
    }).join('\n') + '\n';
  }
  if (format === 'splunk-hec') {
    return events.map((event) => {
      const timestamp = Date.parse(event.occurred_at);
      return JSON.stringify({
        time: Number.isFinite(timestamp) ? timestamp / 1000 : Date.now() / 1000,
        host: event.sensor_id || 'trapman',
        source: options.source || 'trapman-next',
        sourcetype: options.sourcetype || '_json',
        event: toEcs(event)
      });
    }).join('');
  }
  if (format === 'sentinel-dcr') return JSON.stringify(events.map(toEcs));\n  if (format === 'wazuh-jsonl') return events.map((event) => JSON.stringify(toEcs(event))).join('\\n') + '\\n';
  if (format === 'thehive-alert') {
    return JSON.stringify(events.map((event) => {
      const ip = event.source?.ip || 'unknown';
      const id = String(event.id || ((event.sensor_id || 'sensor') + '-' + (event.occurred_at || Date.now()))).slice(0, 128);
      const techniques = (event.activity?.techniques || []).map((item) => item.id).filter(Boolean);
      return {
        type: 'Trapman honeypot interaction',
        source: 'Trapman Next',
        sourceRef: id,
        title: 'Honeypot interaction from ' + ip,
        description: 'Sensor ' + (event.sensor_id || 'unknown') + ' observed ' + (event.request?.method || 'request') + ' ' + (event.request?.path || '/') + '; this is a defensive observation, not verified attribution.',
        severity: techniques.includes('T1110') ? 2 : 1,
        tlp: 2,
        tags: ['trapman', ...techniques.map((item) => 'attack:' + item)],
        artifacts: ip === 'unknown' ? [] : [{ dataType: 'ip', data: ip, message: 'Source address observed by honeypot' }]
      };
    }));
  }
  if (format === 'misp-event') {
    return JSON.stringify(events.map((event) => {
      const ip = event.source?.ip || '';
      const attributes = ip ? [{ type: 'ip-src', category: 'Network activity', value: ip, to_ids: true, comment: 'Observed source address; honeypot telemetry is not proof of malicious ownership' }] : [];
      const tags = (event.activity?.techniques || []).map((item) => 'misp-galaxy:mitre-attack-pattern=' + item.id);
      return {
        Event: {
          info: 'Trapman Next observation ' + (event.id || event.occurred_at || ''),
          distribution: 0,
          threat_level_id: 3,
          analysis: 2,
          date: String((event.occurred_at || new Date().toISOString()).slice(0, 10)),
          Tag: [...tags, 'tlp:amber'].map((name) => ({ name })),
          Attribute: attributes
        }
      };
    }));
  }
  throw new Error('unsupported SIEM format: ' + format);
}

export function endpointHeaders(format, token) {
  const headers = {
    'content-type': format === 'cef' ? 'text/plain' : format === 'elastic-bulk' ? 'application/x-ndjson' : 'application/json',
    accept: 'application/json'
  };
  if (token) {
    if (format === 'splunk-hec') headers.authorization = 'Splunk ' + token;
    else if (format === 'elastic-bulk') headers.authorization = 'ApiKey ' + token;
    else if (format === 'thehive-alert') headers.authorization = 'Bearer ' + token;
    else if (format === 'misp-event') headers.authorization = token;
    else headers.authorization = 'Bearer ' + token;
  }
  return headers;
}
