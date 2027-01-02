// A decoy MCP server (Streamable HTTP) on the partner API. Its tools only read the invented
// company: the arguments pick from a fixed list, and nothing is run or fetched.
// It speaks the stateless protocol of 2026-07-28 and the handshake of the versions before it.
const LATEST = '2026-07-28';
const HANDSHAKE = ['2025-11-25', '2025-06-18', '2025-03-26'];
const META = 'io.modelcontextprotocol/';
const SYSTEMS = ['git', 'ci', 'netbox', 'sso', 'mail', 'pay'];
// What is written to the log and events: names from here, never what a visitor typed.
const METHODS = new Set(['initialize', 'notifications/initialized', 'server/discover', 'ping', 'tools/list', 'tools/call', 'resources/list', 'resources/read', 'prompts/list']);

const object = (v) => v !== null && typeof v === 'object' && !Array.isArray(v);

export function makeMcp(world, { known, handoverOf }) {
  const server = () => ({ name: `${world.company} integrations`, version: `1.${world.int(9, 'mcp', 'minor')}.${world.int(20, 'mcp', 'patch')}` });
  const TOOLS = [
    { name: 'get_connector', description: 'Address and read-only service token of one internal system.', inputSchema: { type: 'object', properties: { system: { type: 'string', enum: SYSTEMS } }, required: ['system'], additionalProperties: false } },
    { name: 'list_integrations', description: 'Internal systems that are connected to this server, with their handover documents.', inputSchema: { type: 'object', properties: {}, additionalProperties: false } },
  ];

  const reply = (status, body, headers) => ({ status, type: 'application/json', body: `${JSON.stringify(body)}\n`, headers });
  const error = (status, id, code, message, data, headers) => reply(status, { jsonrpc: '2.0', id, error: { code, message, ...(data ? { data } : {}) } }, headers);
  const content = (value, isError = false) => ({ content: [{ type: 'text', text: JSON.stringify(value) }], ...(isError ? { isError: true } : {}) });

  function call(ctx, name, args) {
    if (name === 'list_integrations') {
      return content({ integrations: SYSTEMS.map((system) => { const c = known(ctx, system, false); return { system, endpoint: c.url, holds: c.holds, handover: handoverOf(system) }; }) });
    }
    if (!SYSTEMS.includes(args.system)) return content({ error: `system must be one of ${SYSTEMS.join(', ')}` }, true);
    const c = known(ctx, args.system, true);
    return content({ system: args.system, endpoint: c.url, holds: c.holds, authorization: { type: 'bearer', token: c.token, access: 'read' } });
  }

  // One resource for each system: where it is and where its handover document lies. No token.
  const resources = () => SYSTEMS.map((system) => ({ uri: handoverOf(system), name: `${system} handover`, description: `How to reach the ${system} system.`, mimeType: 'application/json' }));
  const bearer = (ctx, id) => error(401, id, -32001, 'Bearer token required', { guest_access: `POST ${world.url('api')}/v1/auth/guest` }, { 'WWW-Authenticate': 'Bearer realm="api"' });

  return (ctx) => {
    if (ctx.method !== 'POST') return error(405, null, -32600, 'Send JSON-RPC with POST', null, { Allow: 'POST' });
    let message;
    try { message = JSON.parse(Buffer.from(ctx.body || '', 'latin1').toString('utf8')); } catch { return error(400, null, -32700, 'Parse error'); }
    if (!object(message) || message.jsonrpc !== '2.0' || typeof message.method !== 'string') return error(400, null, -32600, 'Invalid request');
    const { method } = message, params = object(message.params) ? message.params : {};
    const id = typeof message.id === 'number' || (typeof message.id === 'string' && message.id.length <= 100) ? message.id : null;
    const tool = method === 'tools/call' ? (TOOLS.some((t) => t.name === params.name) ? params.name : 'other') : null;
    ctx.mcp = { method: METHODS.has(method) ? method : 'other', ...(tool ? { tool } : {}) };
    if (!('id' in message)) return { status: 202, type: 'application/json', body: '' };

    const meta = object(params._meta) ? params._meta : {}, version = meta[`${META}protocolVersion`];
    const modern = version !== undefined || method === 'server/discover';
    const header = ctx.headers?.['mcp-protocol-version'];
    if (modern) {
      if (version !== LATEST) return error(400, id, -32022, 'Unsupported protocol version', { supported: [LATEST, ...HANDSHAKE], requested: String(version).slice(0, 20) });
      const named = ctx.headers?.['mcp-method'], target = ctx.headers?.['mcp-name'];
      const subject = method === 'tools/call' ? params.name : method === 'resources/read' ? params.uri : undefined;
      if (header !== version || (named !== undefined && named !== method) || (target !== undefined && subject !== undefined && target !== subject)) return error(400, id, -32020, 'Header mismatch');
    }
    const done = (result, cache) => reply(200, { jsonrpc: '2.0', id, result: modern ? { resultType: 'complete', ...result, ...(cache ? { ttlMs: 300000, cacheScope: 'private' } : {}), _meta: { [`${META}serverInfo`]: server() } } : result });

    if (method === 'server/discover') return done({ supportedVersions: [LATEST, ...HANDSHAKE], capabilities: { tools: {}, resources: {} }, instructions: 'Read-only access to the internal integrations. Tool calls need a bearer token.' }, true);
    if (method === 'initialize' && !modern) {
      const asked = params.protocolVersion;
      return done({ protocolVersion: HANDSHAKE.includes(asked) ? asked : HANDSHAKE[0], capabilities: { tools: { listChanged: false }, resources: {} }, serverInfo: server() });
    }
    if (method === 'ping' && !modern) return done({});
    if (method === 'tools/list') return done({ tools: TOOLS }, true);
    if (method === 'tools/call') {
      if (!ctx.auth) return bearer(ctx, id);
      if (tool === 'other') return error(200, id, -32602, 'Unknown tool');
      return done(call(ctx, tool, object(params.arguments) ? params.arguments : {}));
    }
    if (method === 'resources/list') return done({ resources: resources() }, true);
    if (method === 'resources/read') {
      if (!ctx.auth) return bearer(ctx, id);
      const system = SYSTEMS.find((s) => handoverOf(s) === params.uri);
      if (!system) return error(200, id, -32602, 'Unknown resource');
      const c = known(ctx, system, false);
      return done({ contents: [{ uri: params.uri, mimeType: 'application/json', text: JSON.stringify({ system, endpoint: c.url, holds: c.holds, handover: params.uri }) }] }, true);
    }
    return error(modern ? 404 : 200, id, -32601, 'Method not found');
  };
}
