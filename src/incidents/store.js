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
const object = (value) => value !== null && typeof value === 'object' && !Array.isArray(value);
const time = (value) => typeof value === 'string' && Number.isFinite(Date.parse(value));

// A refusal the analyst can act on. Anything else, such as a failed write, is a fault of the server.
export class IncidentError extends Error {
  constructor(message, status = 400) {
    super(message);
    this.name = 'IncidentError';
    this.status = status;
  }
}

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
      if (!object(incident) || !/^[0-9a-f-]{36}$/.test(incident.id) || ids.has(incident.id) ||
          !time(incident.created_at) || !time(incident.updated_at) ||
          !text(incident.title, 160) || !text(incident.summary, 2000) ||
          !STATES.has(incident.state) || !SEVERITIES.has(incident.severity) ||
          !Array.isArray(incident.evidence_ids) || incident.evidence_ids.length > 100 ||
          !Array.isArray(incident.decisions) || incident.decisions.length > this.maxAuditEntries ||
          !Array.isArray(incident.audit) || incident.audit.length > this.maxAuditEntries ||
          ![...incident.decisions, ...incident.audit].every((entry) => object(entry) && time(entry.at))) {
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

  async persist(state = this.state) {
    const temp = join(this.dir, '.incidents-' + randomUUID() + '.tmp');
    try {
      await writeFile(temp, JSON.stringify(state) + '\n', { mode: 0o600, flag: 'wx' });
      await chmod(temp, 0o600);
      await rename(temp, this.file);
      await chmod(this.file, 0o600);
    } catch (error) {
      await rm(temp, { force: true }).catch(() => {});
      throw error;
    }
  }

  // Changes are made on a copy and count only once they are on disk.
  async update(id, change) {
    return this.exclusive(async () => {
      const index = this.state.incidents.findIndex((item) => item.id === id);
      if (index < 0) throw new IncidentError('incident not found', 404);
      const incident = clone(this.state.incidents[index]);
      change(incident);
      const next = { ...this.state, incidents: this.state.incidents.with(index, incident) };
      await this.persist(next);
      this.state = next;
      return clone(incident);
    });
  }

  appendDecision(incident, decision) {
    incident.decisions.push(decision);
    if (incident.decisions.length > this.maxAuditEntries) incident.decisions.splice(0, incident.decisions.length - this.maxAuditEntries);
  }

  appendAudit(incident, action, details) {
    incident.audit.push({ at: this.timestamp(), action, details });
    if (incident.audit.length > this.maxAuditEntries) incident.audit.splice(0, incident.audit.length - this.maxAuditEntries);
    incident.updated_at = incident.audit.at(-1).at;
  }

  list({ limit = 100, state } = {}) {
    if (!Number.isInteger(limit) || limit < 1 || limit > 500) throw new IncidentError('limit must be from 1 to 500');
    if (state !== undefined && !STATES.has(state)) throw new IncidentError('invalid incident state');
    return clone(this.state.incidents.filter((item) => !state || item.state === state)
      .sort((a, b) => b.updated_at.localeCompare(a.updated_at)).slice(0, limit));
  }

  async create(input = {}) {
    return this.exclusive(async () => {
      if (!object(input)) throw new IncidentError('a JSON object is required');
      if (!text(input.title, 160) || !text(input.summary, 2000)) throw new IncidentError('title and summary are required (160/2000 characters max)');
      const severity = input.severity ?? 'moderate';
      if (!SEVERITIES.has(severity)) throw new IncidentError('invalid incident severity');
      const evidence = input.evidence_ids ?? [];
      if (!Array.isArray(evidence) || evidence.length > 100 || evidence.some((id) => !text(id, 128))) throw new IncidentError('evidence_ids must contain at most 100 non-empty IDs');
      if (this.state.incidents.length >= this.maxIncidents) throw new IncidentError('incident capacity reached', 409);
      const at = this.timestamp();
      const incident = {
        id: randomUUID(), title: clean(input.title), summary: clean(input.summary),
        severity, state: 'open', evidence_ids: [...new Set(evidence.map(clean))],
        decisions: [], created_at: at, updated_at: at,
        audit: [{ at, action: 'incident.created', details: { state: 'open', severity } }]
      };
      const next = { ...this.state, incidents: [...this.state.incidents, incident] };
      await this.persist(next);
      this.state = next;
      return clone(incident);
    });
  }

  async transition(id, nextState, note) {
    return this.update(id, (incident) => {
      if (!STATES.has(nextState) || !TRANSITIONS[incident.state].has(nextState)) throw new IncidentError('invalid incident state transition');
      if (!text(note, 2000)) throw new IncidentError('a decision note is required (2000 characters max)');
      const previous = incident.state;
      incident.state = nextState;
      this.appendDecision(incident, { at: this.timestamp(), kind: 'state-transition', from: previous, to: nextState, note: clean(note) });
      this.appendAudit(incident, 'incident.state-changed', { from: previous, to: nextState, note: clean(note) });
    });
  }

  async decide(id, input = {}) {
    return this.update(id, (incident) => {
      if (!object(input) || !text(input.note, 2000)) throw new IncidentError('a decision note is required (2000 characters max)');
      const kind = input.kind ?? 'analyst-note';
      if (!['analyst-note', 'containment-approved', 'containment-rejected', 'closure-approved'].includes(kind)) throw new IncidentError('unsupported decision kind');
      this.appendDecision(incident, { at: this.timestamp(), kind, note: clean(input.note), approved_action: null });
      this.appendAudit(incident, 'incident.decision-recorded', { kind, note: clean(input.note) });
    });
  }
}
