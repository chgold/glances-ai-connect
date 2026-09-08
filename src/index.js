const express = require('express');
const fetch = require('node-fetch');

/**
 * Glances sidecar over the REST API (glances -w). Verified gotchas from
 * glances.readthedocs.io (4.x):
 *  - NO auth by default; optional HTTP Basic (--password) or JWT
 *    (POST /api/4/token). We send Basic only when GLANCES_USER/PASSWORD are set.
 *    Default port 61208. Base path is /api/4 (NOT /api/3).
 *  - Every plugin is GET /api/4/{plugin}; GET /api/4/all is the whole stats
 *    object (warm-cache, cheap to poll).
 *  - The Docker/Podman/LXD plugin is named "containers" in 4.x (NOT "docker").
 *  - Field access is /api/4/{plugin}/{item}; filter-by-value is
 *    /api/4/{plugin}/{item}/value/{value} (the word "value" is literal).
 *  - Responses are always JSON; some plugins return arrays (fs/network/diskio/
 *    sensors/processlist/containers), others objects (cpu/mem/load/uptime/system).
 *
 * Env:
 *   GLANCES_BASE_URL   e.g. http://localhost:61208
 *   GLANCES_USER + GLANCES_PASSWORD   (optional) HTTP Basic
 */
function baseUrl() {
  const u = process.env.GLANCES_BASE_URL;
  if (!u) throw new Error('GLANCES_BASE_URL not set');
  return u.replace(/\/$/, '');
}
function authHeader() {
  const u = process.env.GLANCES_USER, p = process.env.GLANCES_PASSWORD;
  if (u && p) return 'Basic ' + Buffer.from(`${u}:${p}`).toString('base64');
  return null;
}

async function glances(path) {
  const headers = { Accept: 'application/json' };
  const a = authHeader();
  if (a) headers.Authorization = a;
  const res = await fetch(`${baseUrl()}/api/4${path}`, { headers });
  const text = await res.text();
  if (!res.ok) {
    const err = new Error(text ? text.slice(0, 200) : `Glances ${res.status}`);
    err.statusCode = res.status; err.code = 'glances_error';
    throw err;
  }
  try { return text ? JSON.parse(text) : { ok: true }; } catch (_e) { return { raw: text }; }
}

const tools = [
  {
    name: 'glances.listPlugins',
    description: 'List all available Glances plugin names.',
    input_schema: { type: 'object', properties: {} },
    required_scope: 'read',
    handler: () => glances('/pluginslist'),
  },
  {
    name: 'glances.getCpu',
    description: 'Get CPU stats (total, user, system, idle, iowait).',
    input_schema: { type: 'object', properties: {} },
    required_scope: 'read',
    handler: () => glances('/cpu'),
  },
  {
    name: 'glances.getMemory',
    description: 'Get memory (RAM) stats (total, used, free, percent).',
    input_schema: { type: 'object', properties: {} },
    required_scope: 'read',
    handler: () => glances('/mem'),
  },
  {
    name: 'glances.getLoad',
    description: 'Get load average (min1, min5, min15, cpucore).',
    input_schema: { type: 'object', properties: {} },
    required_scope: 'read',
    handler: () => glances('/load'),
  },
  {
    name: 'glances.getFilesystem',
    description: 'Get filesystem usage per mount point (array).',
    input_schema: { type: 'object', properties: {} },
    required_scope: 'read',
    handler: () => glances('/fs'),
  },
  {
    name: 'glances.getNetwork',
    description: 'Get per-interface network stats (array).',
    input_schema: { type: 'object', properties: {} },
    required_scope: 'read',
    handler: () => glances('/network'),
  },
  {
    name: 'glances.getProcessCount',
    description: 'Get process counts (total, running, sleeping, thread).',
    input_schema: { type: 'object', properties: {} },
    required_scope: 'read',
    handler: () => glances('/processcount'),
  },
  {
    name: 'glances.getTopProcesses',
    description: 'Get the top N processes (defaults to 10) to keep the payload small.',
    input_schema: { type: 'object', properties: { n: { type: 'integer' } } },
    required_scope: 'read',
    handler: (p) => glances(`/processlist/top/${p.n || 10}`),
  },
  {
    name: 'glances.getSensors',
    description: 'Get hardware sensor readings (temperatures/fans, array).',
    input_schema: { type: 'object', properties: {} },
    required_scope: 'read',
    handler: () => glances('/sensors'),
  },
  {
    name: 'glances.getDiskIO',
    description: 'Get per-disk I/O counters (array).',
    input_schema: { type: 'object', properties: {} },
    required_scope: 'read',
    handler: () => glances('/diskio'),
  },
  {
    name: 'glances.getContainers',
    description: 'Get running containers (Docker/Podman/LXD). The 4.x plugin is "containers".',
    input_schema: { type: 'object', properties: {} },
    required_scope: 'read',
    handler: () => glances('/containers'),
  },
  {
    name: 'glances.getSystem',
    description: 'Get system info (hostname, OS, distro) + uptime.',
    input_schema: { type: 'object', properties: {} },
    required_scope: 'read',
    handler: async () => { const [system, uptime] = await Promise.all([glances('/system'), glances('/uptime').catch(() => null)]); return { system, uptime }; },
  },
  {
    name: 'glances.getAllStats',
    description: 'Get all plugin stats at once (efficient single call).',
    input_schema: { type: 'object', properties: {} },
    required_scope: 'read',
    handler: () => glances('/all'),
  },
  {
    name: 'glances.getPlugin',
    description: 'Get any plugin by name (e.g. gpu, raid, wifi, ports).',
    input_schema: { type: 'object', required: ['plugin'], properties: { plugin: { type: 'string' }, item: { type: 'string' } } },
    required_scope: 'read',
    handler: (p) => glances(`/${encodeURIComponent(p.plugin)}${p.item ? `/${encodeURIComponent(p.item)}` : ''}`),
  },
];

function loadPro() {
  try {
    const Pro = require('glances-ai-connect-pro');
    return typeof Pro === 'function' ? Pro({ glances }) : (Array.isArray(Pro) ? Pro : []);
  } catch (_e) { return []; }
}

function buildManifest(all) {
  return {
    protocol: 'servio/1.0',
    plugin: { slug: 'glances-ai-connect', name: 'Glances AI Connect', version: require('../package.json').version },
    tools: all.map((t) => ({ name: t.name, description: t.description, input_schema: t.input_schema, required_scope: t.required_scope })),
  };
}

function createApp() {
  const app = express();
  app.use(express.json({ limit: '2mb' }));
  const all = [...tools, ...loadPro()];
  const byName = Object.fromEntries(all.map((t) => [t.name, t]));
  app.get('/api/aiconnect-manifest', (req, res) => res.json(buildManifest(all)));
  app.post('/api/aiconnect-tools/:name', async (req, res) => {
    const t = byName[req.params.name];
    if (!t) return res.status(404).json({ success: false, code: 'not_found', error: 'Tool not found' });
    try { res.json({ success: true, data: await t.handler(req.body || {}) }); }
    catch (err) { res.status(err.statusCode || 500).json({ success: false, code: err.code || 'error', error: err.message }); }
  });
  app.get('/health', (req, res) => res.json({ ok: true, tools: all.length }));
  return app;
}

if (require.main === module) {
  const port = Number(process.env.PORT || 3244);
  createApp().listen(port, '0.0.0.0', () => console.log(`Glances AI Connect on ${port}`));
}

module.exports = { createApp, glances, tools };
