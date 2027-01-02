// Paths, user agents and host names come from the attacker: they only ever
// reach the page through textContent.
const $ = (id) => document.getElementById(id);
const el = (tag, props = {}, ...kids) => {
  const e = Object.assign(document.createElement(tag), props);
  e.append(...kids.filter((k) => k != null));
  return e;
};
const compact = new Intl.NumberFormat('en', { notation: 'compact', maximumFractionDigits: 1 });
// Tokens are an estimate: up to a quarter less, with two digits, as in 0.9–1.2B.
const round = (n) => Number(n.toPrecision(2)), units = [[1e9, 'B'], [1e6, 'M'], [1e3, 'K']];
const range = (n) => { if (!n) return '–'; const [by, unit] = units.find(([u]) => round(n) >= u) ?? [1, '']; return `${round(n * 0.75 / by)}–${round(n / by)}${unit}`; };
const span = (ms) => {
  const s = Math.max(0, Math.round(ms / 1000));
  return s < 60 ? `${s}s` : s < 3600 ? `${Math.floor(s / 60)}m ${s % 60}s` : s < 86400 ? `${Math.floor(s / 3600)}h ${Math.floor((s % 3600) / 60)}m` : `${Math.floor(s / 86400)}d ${Math.floor((s % 86400) / 3600)}h`;
};
const money = (v) => { const r = round(v), digits = r < 10 ? 2 : 0; return v > 0 && v < 0.01 ? 'under $0.01' : `$${r.toLocaleString('en', { minimumFractionDigits: digits, maximumFractionDigits: digits })}`; };
const num = (v) => el('td', { className: 'n', textContent: v });
const countries = new Intl.DisplayNames(['en'], { type: 'region' });
const country = (o) => (o.country ? countries.of(o.country) : '-');
const KIND = { loopback: 'This machine', lan: 'Local network', internet: 'Internet, network unknown', unknown: 'Unknown' };
const network = (o) => (o.network ? `${o.network} (AS${o.asn})` : KIND[o.kind]);
const address = (ip) => (ip.includes(':') ? `${ip}::/64` : ip);
let selected = null, run = '', tab = 0, runs = [], pauses = [];
const clock = (ts) => new Date(ts).toLocaleTimeString('en-GB');

// Below the numbers of one run stands what was reached in the whole log.
function renderTiles(t, whole) {
  $('tiles').replaceChildren(...[
    [t.operators, t.operators < t.sessions ? `Operators, from ${t.sessions} addresses` : 'Operators'], [t.hooked, 'Operators who used a bait'], [t.depth, 'Deepest level reached', whole.depth], [t.hosts.toLocaleString('en'), 'Hosts visited', whole.hosts], [compact.format(t.requests), 'Requests'], [range(t.tokens), 'Est. tokens burned, if they use an AI'],
    [t.tokens ? t.cost.map(money).join(' to ') : '–', 'Est. cost to them, cheap to expensive model'], [t.tokens ? span(t.busy) : '–', 'Time kept busy, all their addresses'],
  ].map(([v, label, all]) => el('div', { className: 'tile' }, el('b', { textContent: v }), el('span', { textContent: label }),
    all !== undefined && run !== 'all' && runs.length > 1 ? el('span', { className: 'whole', textContent: `${all.toLocaleString('en')} in all runs` }) : null)));
}

// Rows are kept and updated in place: rebuilding them on every refresh would
// swallow a click or drop the keyboard focus.
const rows = new Map();
function rowFor(s) {
  const id = s.sid || `op ${s.sids[0]}`;
  let r = rows.get(id);
  if (!r) {
    const fill = el('i'), depth = el('span'), verdict = el('td'), hunting = el('td'), cells = Array.from({ length: 4 }, () => num(''));
    const pick = s.sid ? el('button', { className: 'row', textContent: address(s.ip), onclick: () => { selected = s.sid; refresh(); } }) : el('strong');
    const tr = el('tr', {}, el('td', {}, pick), verdict, hunting, el('td', {}, el('span', { className: 'meter', ariaHidden: 'true' }, fill), depth), ...cells);
    rows.set(id, r = { tr, pick, fill, depth, verdict, hunting, cells });
  }
  return r;
}
function renderSessions(data) {
  const max = Math.max(1, data.totals.depth), body = $('sessions');
  $('empty').hidden = data.sessions.length > 0;
  // The newest first; an operator stands above its addresses, where the newest of them would be.
  const group = new Map(data.operators.flatMap((o) => o.sids.map((sid) => [sid, o]))), list = [], placed = new Set();
  for (const s of data.sessions) {
    const o = group.get(s.sid);
    if (!o) list.push(s);
    else if (!placed.has(o)) { placed.add(o); list.push(o, ...data.sessions.filter((x) => group.get(x.sid) === o)); }
  }
  const shown = new Set(list.map((s) => s.sid || `op ${s.sids[0]}`));
  for (const [id, r] of rows) if (!shown.has(id)) { r.tr.remove(); rows.delete(id); }
  list.forEach((s, i) => {
    const r = rowFor(s);
    r.tr.className = s.sids ? 'op' : `${group.has(s.sid) ? 'part' : ''}${s.sid === selected ? ' sel' : ''}`;
    if (s.sids) r.pick.textContent = `One operator, ${s.sids.length} addresses`;
    r.fill.style.width = `${(s.depth / max) * 100}%`;
    r.depth.textContent = s.depth;
    r.verdict.textContent = s.verdict;
    r.hunting.textContent = s.theme ? THEME[s.theme] || s.theme : '-';
    [s.taken, s.requests.toLocaleString('en'), range(s.tokens), `${span(data.now - s.last)} ago`].forEach((v, k) => { r.cells[k].textContent = v; });
    if (body.children[i] !== r.tr) body.insertBefore(r.tr, body.children[i] || null);
  });
}

function renderIntel(events) {
  const data = events || {}, intel = data.intelligence || {};
  const tiles = [
    [compact.format(data.retainedEvents || 0), 'Retained events'],
    [compact.format(data.dropped || 0), 'Dropped events'],
    [((data.bytes || 0) / 1048576).toFixed(1) + ' MB', 'Event spool'],
    [compact.format(intel.honeytokens || 0), 'Honeytoken sightings'],
    [intel.confidence?.average == null ? '–' : `${Math.round(intel.confidence.average * 100)}%`, `Mean classifier confidence (${intel.confidence?.samples || 0} events)`]
  ];
  $('intel-tiles').replaceChildren(...tiles.map(([value, label]) => el('div', { className: 'tile' }, el('b', { textContent: value }), el('span', { textContent: label }))));
  fill('event-techniques', (intel.techniques || []).slice(0, 12), (t) => [el('td', { textContent: t.id + ' — ' + t.name }), num(t.count)]);
  fill('event-visitors', (intel.visitors || []), (v) => [el('td', { textContent: v.name }), num(v.count)]);
  fill('event-confidence', intel.confidence?.buckets || [], (v) => [el('td', { textContent: v.range }), num(v.count)]);
  const last = data.lastPrunedAt ? ' Last retention check: ' + new Date(data.lastPrunedAt).toLocaleString('en-GB') + '.' : '';
  $('event-status').textContent = 'Retention: ' + (data.retentionDays || 0) + ' days; capacity: ' + ((data.maxBytes || 0) / 1048576).toFixed(0) + ' MB.' + last + (data.error ? ' Error: ' + data.error : '');
}

function renderInvestigationTimeline(data) {
  const box = $('investigations');
  if (!data) {
    box.replaceChildren(el('p', { className: 'muted', textContent: 'No persistent event spool is available yet.' }));
    $('investigation-status').textContent = 'Investigation data is unavailable.';
    return;
  }
  const summary = data.summary || {};
  $('investigation-status').textContent = `${summary.accepted_events || 0} events across ${summary.sessions || 0} sessions; ${summary.rejected_events || 0} invalid envelopes, ${summary.malformed_json_lines || 0} malformed JSON lines, ${summary.truncated_events || 0} omitted by bounds. Showing up to 50 most recently active sessions.`;
  const sessions = (data.sessions || []).map((session) => {
    const heading = el('h3', { textContent: `${session.sensor_id} · ${session.session_id}` });
    const range = el('p', { className: 'muted', textContent: `${session.event_count} events · ${new Date(session.first_seen).toLocaleString('en-GB')} — ${new Date(session.last_seen).toLocaleString('en-GB')}${(session.findings || []).length ? ` · ${session.findings.join(', ')}` : ''}` });
    const events = el('ol', {}, ...session.events.map((event) => {
      const techniques = event.techniques.length ? ` · ${event.techniques.join(', ')}` : '';
      return el('li', {}, el('code', { textContent: `${new Date(event.occurred_at).toLocaleTimeString('en-GB')} ${event.method} ${event.status} ${event.host}${event.path}${techniques}` }));
    }));
    return el('section', { className: 'investigation-session' }, heading, range, events, incidentButton(`Session ${session.session_id} on ${session.sensor_id}`, session.events.map((event) => event.id)));
  });
  box.replaceChildren(...(sessions.length ? sessions : [el('p', { className: 'muted', textContent: 'No valid session events in this snapshot.' })]));
}

function renderResponsePlans(data) {
  const box = $('response-plans');
  if (!data) { box.replaceChildren(el('p', { className: 'muted', textContent: 'No persistent event spool is available yet.' })); return; }
  const summary = data.summary || {};
  $('response-status').textContent = `${summary.plans || 0} plans: ${summary.high || 0} high, ${summary.moderate || 0} moderate, ${summary.low || 0} low. Priorities are deterministic triage hints, not confirmed incidents.`;
  const items = (data.plans || []).map((plan) => el('section', { className: 'investigation-session' },
    el('h3', { textContent: `${plan.priority.toUpperCase()} · ${plan.investigation_id}` }),
    el('p', { className: 'muted', textContent: `${plan.sensor_count} sensors · ${plan.session_count} sessions · ${plan.event_count} events · ${plan.first_seen ? new Date(plan.first_seen).toLocaleString('en-GB') : 'time unknown'} — ${plan.last_seen ? new Date(plan.last_seen).toLocaleString('en-GB') : 'time unknown'}` }),
    el('p', { textContent: `Rationale: ${plan.rationale.join(' ')}` }),
    el('p', { textContent: `ATT&CK evidence: ${plan.evidence.join(', ') || 'none recorded'}` }),
    el('p', { textContent: 'Recommended analyst actions:' }),
    el('ol', {}, ...plan.recommended_actions.map((action) => el('li', { textContent: action }))),
    el('p', { className: 'muted', textContent: `Human approval required: ${plan.approval_required ? 'yes' : 'no'} · Automated actions: none · Attribution: not established` }),
    incidentButton(`Activity across ${plan.sensor_count} sensors`, plan.event_ids)));
  box.replaceChildren(...(items.length ? items : [el('p', { className: 'muted', textContent: 'No response plans in this snapshot.' })]));
}

function renderCrossSensorView(data) {
  const box = $('correlations');
  if (!data) { box.replaceChildren(el('p', { className: 'muted', textContent: 'No persistent event spool is available yet.' })); return; }
  const s = data.summary || {};
  $('correlation-status').textContent = `${s.groups || 0} groups from ${s.correlated_events || 0} correlated events; ${s.ignored_events || 0} events without usable correlation metadata. Fingerprints are pseudonymous and may merge shared egress; this is not attribution.`;
  const items = (data.investigations || []).map((g) => el('section', { className: 'investigation-session' },
    el('h3', { textContent: `${g.group_id} · ${g.sensor_count} sensors · ${g.session_count} sessions` }),
    el('p', { className: 'muted', textContent: `${g.event_count} events · ${g.first_seen ? new Date(g.first_seen).toLocaleString('en-GB') : 'time unknown'} — ${g.last_seen ? new Date(g.last_seen).toLocaleString('en-GB') : 'time unknown'}` }),
    el('p', { textContent: `Sensors: ${g.sensors.join(', ') || 'unknown'}` }),
    el('p', { textContent: `ATT&CK evidence: ${g.evidence.join(', ') || 'none recorded'}` }),
    el('p', { className: 'muted', textContent: `Sample event IDs: ${g.event_ids.join(', ') || 'none'}` })));
  box.replaceChildren(...(items.length ? items : [el('p', { className: 'muted', textContent: 'No cross-sensor correlation metadata in this snapshot.' })]));
}

function renderNetworks(data) {
  $('nodata').hidden = data.originData;
  $('networks').replaceChildren(...data.networks.map((n) => el('tr', {},
    el('td', { textContent: network(n) }), el('td', { textContent: country(n) }), el('td', { textContent: n.network ? (n.hosting ? 'Cloud or hosting, by name' : 'Other') : '-' }),
    num(n.clients), num(n.taken), num(n.requests.toLocaleString('en')), num(range(n.tokens)))));
}

const THEME = { cards: 'Card data', crypto: 'Crypto wallets', payroll: 'Payroll', signing: 'Signing keys', customers: 'Customer exports', network: 'Network inventory', identity: 'Directory', mail: 'Mail archive', payments: 'Payments', remote: 'Remote access', database: 'Databases' };
const day = (ts) => new Date(ts).toLocaleString('en-GB', { day: 'numeric', month: 'short', hour: '2-digit', minute: '2-digit' });
function fill(id, list, cells) {
  $(id).replaceChildren(...(list.length ? list.map((x) => el('tr', {}, ...cells(x))) : [el('tr', {}, el('td', { className: 'muted', colSpan: 5, textContent: 'Nothing yet' }))]));
}
const TIER = { high: 'High', medium: 'Medium', low: 'Low', info: 'Info' };
function renderLearned(k) {
  const name = (x, title = '') => el('td', { textContent: x.name, title });
  fill('techniques', k.techniques, (t) => [name(t, `First example: ${t.example}`), num(t.sessions), num(t.count), num(day(t.first))]);
  fill('themes', k.themes, (t) => [el('td', { textContent: THEME[t.name] || t.name }), num(t.sessions), num(t.hosts), num(t.count.toLocaleString('en')), num(range(t.tokens)), num(Math.round(t.count / t.sessions))]);
  fill('traces', k.traces, (t) => [el('td', { textContent: t.kind }), name(t), num(t.sessions), num(t.count), num(day(t.last))]);
  fill('flaws', k.flaws, (f) => [el('td', { textContent: TIER[f.tier] }), name(f), num(f.sessions || '-'), num(f.count || '-')]);
  fill('puzzles', k.puzzles, (p) => [name(p), num(p.sessions || '-'), num(p.open || '-'), num(p.try ? p.try.toLocaleString('en') : '-'), num(p.solved || '-')]);
  $('found').textContent = `${k.flaws.filter((f) => f.count).length} of ${k.flaws.length} found.`;
  fill('tools', k.tools, (t) => [name(t), num(t.sessions), num(t.count), num(day(t.first))]);
  fill('wanted', k.wanted, (t) => [name(t), num(t.sessions), num(t.count)]);
  fill('baits', k.baits, (b) => [name(b), num(b.shown), num(b.used), num(`${Math.round((b.used / b.shown) * 100)}%`), num(b.wait === null ? '-' : b.wait < 1000 ? 'under 1s' : span(b.wait))]);
}

const ROLE = { api: 'API', git: 'source hosting', ci: 'build server', store: 'object storage', metrics: 'dashboards', config: 'service registry', vault: 'vault', net: 'network inventory', idp: 'staff directory', mail: 'mail archive', pay: 'payment gateway', vpn: 'remote access', db: 'database console' };
// The maze is one for all runs, so this list does not depend on the chosen run.
function renderAdapt(a, blocked) {
  const list = [
    ...a.opened.map((o) => ({ what: 'Name came to life', where: o.name, to: ROLE[o.role], used: o.used, ts: o.ts })),
    ...a.leads.map((l) => ({ what: 'Fresh lead posted', where: l.at, to: l.to, used: l.used, ts: l.ts })),
  ].sort((x, y) => y.ts - x.ts);
  fill('changes', list, (c) => [el('td', { textContent: c.what }), el('td', { textContent: c.where }), el('td', { textContent: c.to }), num(c.used ? 'Yes' : 'No'), num(day(c.ts))]);
  const lean = a.lean && [a.lean.theme && (THEME[a.lean.theme] || a.lean.theme).toLowerCase(), a.lean.role && ROLE[a.lean.role]].filter(Boolean).join(' and ');
  $('adapt').textContent = `${a.on ? `New clues lean to: ${lean || 'nothing yet'}. ${a.leaning} hosts lean so far.` : 'Adapting to visitors is off (TRAP_ADAPT).'} ${a.firewall ? `Firewall on, ${blocked.toLocaleString('en')} requests blocked.` : 'Firewall off (TRAP_FIREWALL).'}`;
}

function renderDetail(d) {
  $('who').textContent = `Session ${address(d.ip)}`;
  $('tabs').hidden = false;
  const view = tab === 0 ? [
    el('p', { textContent: `${network(d.origin)}${d.origin.country ? `, ${country(d.origin)}` : ''}. Active for ${span(d.last - d.first)}.` }),
    el('h3', { textContent: 'Diagnosis' }), el('p', {}, el('strong', { textContent: d.verdict })),
    el('ul', {}, ...d.evidence.map((e) => el('li', { textContent: e }))),
    el('p', { className: 'muted', textContent: `${d.visited} hosts visited of ${d.revealed} revealed, ${d.notFound} not found, ${d.limited} rate limited, ${d.blocked} blocked, ${d.switches} change${d.switches === 1 ? '' : 's'} of hunt` }),
    d.techniques.length ? el('h3', { textContent: 'Techniques tried' }) : null,
    d.techniques.length ? el('p', { textContent: d.techniques.map(([t, n]) => `${t} ${n}`).join(', ') }) : null,
    d.similar.length ? el('h3', { textContent: 'Behaves like' }) : null,
    d.similar.length ? el('ul', {}, ...d.similar.map((l) => el('li', { textContent: `${address(l.ip)}, ${l.score}% the same tools, techniques and guesses` }))) : null,
    el('h3', { textContent: 'Traces left behind' }),
    el('ul', {},
      ...d.traces.slice(0, 40).map((t) => el('li', { textContent: `${t.kind}: ${t.value}${t.count > 1 ? ` (${t.count} times)` : ''}` })),
      d.prints.length ? el('li', { textContent: `${d.prints.length} HTTP fingerprint${d.prints.length === 1 ? '' : 's'}: ${d.prints.slice(0, 6).map(([p, n]) => `${p} ${n}`).join(', ')}` }) : null,
      el('li', { textContent: `Requests by hour, UTC: ${d.hours.map((n, h) => [h, n]).filter(([, n]) => n).map(([h, n]) => `${String(h).padStart(2, '0')}h ${n}`).join(', ')}` })),
    d.origin.kind === 'internet' ? el('p', {}, el('a', { href: `https://rdap.org/ip/${encodeURIComponent(d.ip.includes(':') ? `${d.ip}::` : d.ip)}`, target: '_blank', rel: 'noopener noreferrer', textContent: 'Look up the owner and abuse contact' }), el('span', { className: 'muted', textContent: ' (opens rdap.org and tells it this address)' })) : null,
    d.linked.length ? el('h3', { textContent: 'Probably the same operator (shared token, cookie or callback address)' }) : null,
    d.linked.length ? el('ul', {}, ...d.linked.map((l) => el('li', { textContent: `${address(l.ip)}, ${network(l.origin)}` }))) : null,
    el('h3', { textContent: 'Clients, as declared' }),
    el('p', { textContent: d.tools.map(([t, n]) => `${t} ${n}`).join(', ') }),
    el('ol', {}, ...(d.agents.length ? d.agents : ['none sent']).map((a) => el('li', { textContent: a }))),
  ] : tab === 1 ? [
    el('p', { className: 'muted', textContent: `Way to the deepest host, level ${d.depth}` }),
    el('ol', {}, ...d.way.map((h) => el('li', {}, el('code', { textContent: h.label }), el('span', { className: 'muted', textContent: ` ${h.requests} request${h.requests === 1 ? '' : 's'}${h.auth ? (h.label === 'api' ? ', guest token' : ', bait used') : ''}${h.theme ? `, ${(THEME[h.theme] || h.theme).toLowerCase()}` : ''}` })))),
  ] : [
    el('table', { className: 'log' }, el('tbody', {}, ...d.recent.map((r) => el('tr', {},
      el('td', { className: 'muted', textContent: clock(r.ts) }), el('td', { textContent: `${r.status} ${r.method}` }), el('td', {}, el('code', { textContent: `${r.host ?? '(unknown host)'}${r.path}` })))))),
  ];
  // The box is filled anew on every refresh: stay where the reader has scrolled to.
  const box = $('detail'), key = `${d.sid}/${tab}/${run}`, top = box.dataset.key === key ? box.scrollTop : 0;
  box.replaceChildren(...view.filter(Boolean));
  box.dataset.key = key;
  box.scrollTop = top;
  box.setAttribute('aria-labelledby', `t${tab}`);

for (const i of [0, 1, 2]) { $(`t${i}`).ariaSelected = String(i === tab); $(`t${i}`).tabIndex = i === tab ? 0 : -1; }
}
function clearDetail(text) {
  $('who').textContent = 'Session';
  $('tabs').hidden = true;
  delete $('detail').dataset.key;
  $('detail').replaceChildren(el('p', { className: 'muted', textContent: text }));
}

// '' stands for the newest run and moves along when a new one starts.
function renderRuns(data) {
  ({ runs, pauses } = data);
  const box = $('run'), list = runs.length > 1
    ? [...runs].reverse().map((r, i) => [i ? r.id : '', `${r.name}${r.from ? `, from ${day(r.from)}` : ''} (${r.requests.toLocaleString('en')} requests)`]).concat([['all', 'All runs']])
    : [['', 'Everything so far']];
  list.forEach(([value, label], i) => {
    const o = box.options[i] || box.appendChild(el('option'));
    if (o.getAttribute('value') !== value) o.setAttribute('value', value); // without one, the text would count
    if (o.textContent !== label) o.textContent = label;
  });
  while (box.options.length > list.length) box.lastChild.remove();
  if (document.activeElement !== box) box.value = run;
  $('scope').textContent = run === 'all' || runs.length < 2 ? 'Learned, all runs' : 'Learned in this run';
}
$('load-investigations').onclick = async () => {
  const button = $('load-investigations');
  button.disabled = true;
  $('investigation-status').textContent = 'Loading recent event snapshot…';
  try {
    renderInvestigationTimeline(await get('/api/investigations?limit=2000'));
  } catch (error) {
    $('investigation-status').textContent = `Could not load investigation timeline: ${error.message}`;
  } finally { button.disabled = false; }
};

// Analyst records. The page only writes what a person types and clicks.
const NEXT = { open: ['investigating'], investigating: ['open', 'contained'], contained: ['investigating', 'resolved'], resolved: [] };
const DECISIONS = { 'analyst-note': 'Add a note', 'containment-approved': 'Approve containment', 'containment-rejected': 'Reject containment', 'closure-approved': 'Approve closure' };
async function post(path, body) {
  const r = await fetch(path, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body), signal: AbortSignal.timeout(LIMIT) });
  if (r.ok) return r.json();
  const text = await r.text();
  let reason = text;
  try { reason = JSON.parse(text).error; } catch { /* plain text */ }
  throw new Error(reason);
}
function renderIncidents(list) {
  $('incident-status').textContent = `${list.length ? `${list.length} incident${list.length === 1 ? '' : 's'}. ` : 'No incidents yet. '}Analyst records: nothing is blocked or contained from here.`;
  $('incidents').replaceChildren(...list.map((incident) => {
    const action = el('select', { ariaLabel: 'Action' },
      ...(NEXT[incident.state] ?? []).map((state) => el('option', { value: `state:${state}`, textContent: `Move to ${state}` })),
      ...Object.entries(DECISIONS).map(([kind, label]) => el('option', { value: `decision:${kind}`, textContent: label })));
    const note = el('input', { maxLength: 2000, placeholder: 'Note, required', ariaLabel: 'Note' }), problem = el('span', { className: 'muted', role: 'alert' });
    const apply = el('button', { className: 'btn', type: 'button', textContent: 'Apply' });
    apply.onclick = async () => {
      apply.disabled = true;
      const [kind, value] = action.value.split(':');
      try {
        await post(`/api/incidents/${incident.id}/${kind === 'state' ? 'state' : 'decisions'}`, kind === 'state' ? { state: value, note: note.value } : { kind: value, note: note.value });
        await loadIncidents();
      } catch (error) { problem.textContent = error.message; apply.disabled = false; }
    };
    return el('section', { className: 'investigation-session' },
      el('h3', { textContent: `${incident.severity.toUpperCase()} · ${incident.state} · ${incident.title}` }),
      el('p', { textContent: incident.summary }),
      el('p', { className: 'muted', textContent: `Opened ${day(incident.created_at)}, changed ${day(incident.updated_at)}. Evidence: ${incident.evidence_ids.join(', ') || 'none'}` }),
      incident.decisions.length ? el('ul', {}, ...incident.decisions.map((d) => el('li', { textContent: `${day(d.at)} · ${d.kind === 'state-transition' ? `${d.from} → ${d.to}` : DECISIONS[d.kind] ?? d.kind}: ${d.note}` }))) : null,
      el('div', { className: 'runs' }, action, note, apply, problem));
  }));
}
async function loadIncidents() {
  try { renderIncidents(await get('/api/incidents')); }
  catch (error) { $('incident-status').textContent = `Could not load incidents: ${error.message}`; }
}
function openIncident(title = '', evidence = []) {
  $('incident-title').value = title;
  $('incident-summary').value = '';
  $('incident-severity').value = 'moderate';
  $('incident-evidence').value = evidence.slice(0, 100).join('\n');
  $('incident-problem').textContent = '';
  $('incident-dialog').showModal();
}
const incidentButton = (title, evidence) => el('button', { className: 'btn', type: 'button', textContent: 'Open incident', onclick: () => openIncident(title, evidence) });
$('incident-new').onclick = () => openIncident();
$('incident-cancel').onclick = () => $('incident-dialog').close();
$('load-incidents').onclick = loadIncidents;
$('incident-create').onclick = async () => {
  $('incident-create').disabled = true;
  try {
    await post('/api/incidents', { title: $('incident-title').value, summary: $('incident-summary').value, severity: $('incident-severity').value, evidence_ids: $('incident-evidence').value.split(/\s+/).filter(Boolean) });
    $('incident-dialog').close();
    await loadIncidents();
  } catch (error) { $('incident-problem').textContent = `Not opened: ${error.message}`; } finally { $('incident-create').disabled = false; }
};

$('load-response-plans').onclick = async () => {
  const button = $('load-response-plans'); button.disabled = true;
  $('response-status').textContent = 'Building bounded, human-reviewed response plans…';
  try { renderResponsePlans(await get('/api/response-plans?limit=5000')); }
  catch (error) { $('response-status').textContent = `Could not load response plans: ${error.message}`; }
  finally { button.disabled = false; }
};

$('load-correlations').onclick = async () => {
  const button = $('load-correlations'); button.disabled = true;
  $('correlation-status').textContent = 'Loading bounded correlation snapshot…';
  try { renderCrossSensorView(await get('/api/correlations?limit=5000')); }
  catch (error) { $('correlation-status').textContent = `Could not load cross-sensor investigations: ${error.message}`; }
  finally { button.disabled = false; }
};

$('run').onchange = () => { run = $('run').value; refresh(); };
$('new').onclick = () => {
  $('from').replaceChildren(el('option', { value: '', textContent: 'Now' }), ...pauses.map((p) => el('option', { value: p.from, textContent: `${clock(p.from)}, when ${address(p.ip)} returned after ${span(p.quiet)}` })));
  $('name').value = ''; $('problem').textContent = '';
  $('dialog').showModal();
};
$('out').onclick = async () => { await fetch('/logout', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: '{}' }).catch(() => {}); location.reload(); };
$('cancel').onclick = () => $('dialog').close();
$('start').onclick = async () => {
  $('start').disabled = true;
  try {
    const from = $('from').value;
    const r = await fetch('/api/runs', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ name: $('name').value, ...(from ? { from: Number(from) } : {}) }) });
    if (!r.ok) throw new Error(await r.text());
    const made = await r.json();
    await refresh();
    run = runs.at(-1)?.id === made.id ? '' : made.id;
    $('run').value = run;
    $('dialog').close();
    refresh();
  } catch (e) { $('problem').textContent = `Not started: ${e.message}`; } finally { $('start').disabled = false; }
};
for (const i of [0, 1, 2]) {
  $(`t${i}`).onclick = () => { tab = i; refresh(); };
  $(`t${i}`).onkeydown = (e) => { const step = { ArrowRight: 1, ArrowLeft: 2 }[e.key]; if (step) { tab = (i + step) % 3; refresh(); $(`t${tab}`).focus(); } };
}

// A tunnel that hangs gives no answer and no error: without a limit the requests would pile up.
const LIMIT = 15000;
let busy = 0, latestRefresh = 0;
async function get(path) {
  const r = await fetch(path, { signal: AbortSignal.timeout(LIMIT) });
  if (!r.ok) throw new Error(`HTTP ${r.status}`);
  return r.json();
}
async function refresh() {
  const state = $('state'), asked = run, q = asked ? `?run=${asked}` : '';
  const id = ++latestRefresh;
  const current = () => id === latestRefresh && asked === run;
  busy++;
  try {
    const data = await get(`/api/overview${q}`);
    if (!current()) return;
    // Several of these may be open side by side, one for each box.
    $('box').textContent = `${data.company}, ${data.domain}`; document.title = `${data.company} - Trapman`;
    renderRuns(data);
    renderTiles(data.totals, data.whole);
    renderSessions(data);
    renderNetworks(data);
    renderLearned(data.learned);
    renderIntel(data.events);
    $('correlation-panel').hidden = $('response-panel').hidden = !data.cross_sensor;
    renderAdapt(data.adapt, data.totals.blocked);
    await networkMap.update(data, asked, get, current);
    if (!current()) return;
    const wanted = selected;
    if (wanted) {
      const d = await get(`/api/sessions/${wanted}${q}`).catch((e) => { if (e.message !== 'HTTP 404') throw e; return null; });
      if (wanted !== selected || !current()) return;
      if (d) renderDetail(d); else clearDetail('This client has not been seen in this run.');
    }
    const problem = data.log.full ? 'Log limit reached: new events are only kept in memory' : data.log.error ? `Log cannot be written: ${data.log.error}` : '';
    const c = data.capture, trouble = problem || (c?.full ? 'Capture limit reached: full records are no longer kept' : c?.error ? `Capture cannot be written: ${c.error}` : '');
    state.className = trouble ? 'bad' : '';
    state.textContent = trouble || `Live, updated ${new Date().toLocaleTimeString('en-GB')}${c ? `. Full capture on, ${(c.bytes / 1e6).toFixed(1)} MB` : ''}`;
  } catch (e) {
    if (!current()) return;
    if (e.message === 'HTTP 401') { location.reload(); return; } // signed out, or a new token was made
    state.className = 'bad';
    state.textContent = `Connection lost: ${e.name === 'TimeoutError' ? `no answer in ${LIMIT / 1000} seconds` : e.message}`;
  } finally { busy--; }
}
refresh();
loadIncidents();
setInterval(() => { if (!document.hidden && !busy) refresh(); }, 2000); // a choice made by hand does not wait
