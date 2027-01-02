import { randomUUID } from 'node:crypto';
import { chmod, mkdir, readFile, rename, rm, writeFile } from 'node:fs/promises';
import { join } from 'node:path';

const STATES = new Set(['open', 'investigating', 'contained', 'resolved']);
const TRANSITIONS = {
  open: new Set(['investigating']),
  investigating: new Set(['open', 'contained']),
  contained: new Set(['investigating', 'resolved']),
  resolved: new Set()
};
const SEVERITIES = new Set(['low', 'moderate', 'high', 'critical']);
const text = (value, max) => typeof value === 'string' && value.trim().length > 0 && value.trim().length <= max;
const clean = (value) => value.trim();
const clone = (value) => JSON.parse(JSON.stringify(value));

export class IncidentStore {
  constructor({ dir, maxIncidents = 500, maxAuditEntries = 200, now = () => new Date() } = {}) {
    if (!dir) throw new Error('incident store directory is required');
    if (!Number.isInteger(maxIncidents) || maxIncidents < 1 || maxIncidents > 5000) throw new Error('maxIncidents must be from 1 to 5000');
    if (!Number.isInteger(maxAuditEntries) || maxAuditEntries < 1 || maxAuditEntries > 1000) throw new Error('maxAuditEntries must be from 1 to 1000');
    this.dir = dir;
    this.file = join(dir, 'incidents-v1.json');
    this.maxIncidents = maxIncidents;
    this.maxAuditEntries = maxAuditEntries;
    this.now = now;
    this.state = { schema: 'trapman.incidents/v1', incidents: [] };
    this.lock = Promise.resolve();
  }

  exclusive(task) {
    const next = this.lock.then(task, task);
    this.lock = next.catch(() => {});
    return next;
  }

  validateState(value) {
    if (!value || value.schema !== 'trapman.incidents/v1' || !Array.isArray(value.incidents) || value.incidents.length > this.maxIncidents) {
      throw new Error('incident store has an invalid schema or exceeds configured bounds');
    }
    const ids = new Set();
    for (const incident of value.incidents) {
      if (!incident || !/^[0-9a-f-]{36}$/.test(incident.id) || ids.has(incident.id) ||
          !text(incident.title, 160) || !text(incident.summary, 2000) ||
          !STATES.has(incident.state) || !SEVERITIES.has(incident.severity) ||
          !Array.isArray(incident.evidence_ids) || incident.evidence_ids.length > 100 ||
          !Array.isArray(incident.decisions) || incident.decisions.length > this.maxAuditEntries ||
          !Array.isArray(incident.audit) || incident.audit.length > this.maxAuditEntries) {
        throw new Error('incident store contains an invalid incident');
      }
      ids.add(incident.id);
    }
    return value;
  }

  async load() {
    await mkdir(this.dir, { recursive: true, mode: 0o700 });
    await chmod(this.dir, 0o700);
    try {
      const raw = await readFile(this.file, 'utf8');
      this.state = this.validateState(JSON.parse(raw));
      await chmod(this.file, 0o600);
    } catch (error) {
      if (error.code !== 'ENOENT') throw error;
      await this.persist();
    }
    return this;
  }

  timestamp() {
    const value = this.now();
    const date = value instanceof Date ? value : new Date(value);
    if (!Number.isFinite(date.getTime())) throw new Error('incident clock returned an invalid date');
    return date.toISOString();
  }

  async persist() {
    const temp = join(this.dir, '.incidents-' + randomUUID() + '.tmp');
    try {
      await writeFile(temp, JSON.stringify(this.state) + '\n', { mode: 0o600, flag: 'wx' });
      await chmod(temp, 0o600);
      await rename(temp, this.file);
      await chmod(this.file, 0o600);
    } catch (error) {
      await rm(temp, { force: true }).catch(() => {});
      throw error;
    }
  }

  appendAudit(incident, action, details) {
    incident.audit.push({ at: this.timestamp(), action, details });
    if (incident.audit.length > this.maxAuditEntries) incident.audit.splice(0, incident.audit.length - this.maxAuditEntries);
    incident.updated_at = incident.audit.at(-1).at;
  }

  list({ limit = 100, state } = {}) {
    if (!Number.isInteger(limit) || limit < 1 || limit > 500) throw new Error('limit must be from 1 to 500');
    if (state !== undefined && !STATES.has(state)) throw new Error('invalid incident state');
    return clone(this.state.incidents.filter((item) => !state || item.state === state)
      .sort((a, b) => b.updated_at.localeCompare(a.updated_at)).slice(0, limit));
  }

  async create(input = {}) {
    return this.exclusive(async () => {
      if (!text(input.title, 160) || !text(input.summary, 2000)) throw new Error('title and summary are required (160/2000 characters max)');
      const severity = input.severity ?? 'moderate';
      if (!SEVERITIES.has(severity)) throw new Error('invalid incident severity');
      const evidence = input.evidence_ids ?? [];
      if (!Array.isArray(evidence) || evidence.length > 100 || evidence.some((id) => !text(id, 128))) throw new Error('evidence_ids must contain at most 100 non-empty IDs');
      if (this.state.incidents.length >= this.maxIncidents) throw new Error('incident capacity reached');
      const at = this.timestamp();
      const incident = {
        id: randomUUID(), title: clean(input.title), summary: clean(input.summary),
        severity, state: 'open', evidence_ids: [...new Set(evidence.map(clean))],
        decisions: [], created_at: at, updated_at: at,
        audit: [{ at, action: 'incident.created', details: { state: 'open', severity } }]
      };
      this.state.incidents.push(incident);
      await this.persist();
      return clone(incident);
    });
  }

  async transition(id, nextState, note) {
    return this.exclusive(async () => {
      const incident = this.state.incidents.find((item) => item.id === id);
      if (!incident) throw new Error('incident not found');
      if (!STATES.has(nextState) || !TRANSITIONS[incident.state].has(nextState)) throw new Error('invalid incident state transition');
      if (!text(note, 2000)) throw new Error('a decision note is required (2000 characters max)');
      const previous = incident.state;
      incident.state = nextState;
      incident.decisions.push({ at: this.timestamp(), kind: 'state-transition', from: previous, to: nextState, note: clean(note) });
      if (incident.decisions.length > this.maxAuditEntries) incident.decisions.splice(0, incident.decisions.length - this.maxAuditEntries);
      this.appendAudit(incident, 'incident.state-changed', { from: previous, to: nextState, note: clean(note) });
      await this.persist();
      return clone(incident);
    });
  }

  async decide(id, input = {}) {
    return this.exclusive(async () => {
      const incident = this.state.incidents.find((item) => item.id === id);
      if (!incident) throw new Error('incident not found');
      if (!text(input.note, 2000)) throw new Error('a decision note is required (2000 characters max)');
      const kind = input.kind ?? 'analyst-note';
      if (!['analyst-note', 'containment-approved', 'containment-rejected', 'closure-approved'].includes(kind)) throw new Error('unsupported decision kind');
      const decision = { at: this.timestamp(), kind, note: clean(input.note), approved_action: null };
      incident.decisions.push(decision);
      if (incident.decisions.length > this.maxAuditEntries) incident.decisions.splice(0, incident.decisions.length - this.maxAuditEntries);
      this.appendAudit(incident, 'incident.decision-recorded', { kind, note: clean(input.note) });
      await this.persist();
      return clone(incident);
    });
  }
}
