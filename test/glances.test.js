'use strict';
// node --test test/   - unit tests against a fake Glances (no network). Live run: /workspace/platforms/sidecar-instances/qa/plans/glances.js
const test = require('node:test');
const assert = require('node:assert');
const http = require('http');
const kit = require('../src/lib/servio-sidecar-kit');
const { createApp } = require('../src/index');
const { v, makeScrub } = require('../src/services/glancesApi');
const { tools } = require('../src/tools');
const { testUsers, listen, token, call } = require('./helpers');

const seen = []; const PW = 'glances-login-PW-XYZ'; const SECRET = 'FAKEsecretvalue1234567890'; let apiVer = '5';
const P = (pid, name, user, cmd, extra = {}) => ({ pid, name, username: user, status: 'S', cpu_percent: pid % 10, memory_percent: 1.5, num_threads: 2, nice: 0, memory_info: { rss: 1000 * pid, vms: 1 }, io_counters: [0, 0, 100, 200, 0], cmdline: cmd, ...extra });
const PROCS = [
  P(11, 'nginx', 'www', ['nginx', '-g', 'daemon off;']),
  P(12, 'worker', 'app', ['/usr/bin/worker', '--password', SECRET, `--api-key=${SECRET}`, 'https://u:' + SECRET + '@h.example/x?token=' + SECRET]),
  P(13, 'payroll-run', 'hr', ['/opt/payroll', '--month', '12']),
  P(14, 'cron', 'root', ['cron']),
  P(15, 'backup', 'finance', ['backup', '--target', 'nas']),
  P(16, 'sleeper', 'app', ['sleep', '1'], { status: 'R' }),
];
function upstream() {
  const srv = http.createServer((req, res) => {
    seen.push({ method: req.method, url: req.url, auth: req.headers.authorization });
    const send = (st, body) => { res.writeHead(st, { 'content-type': 'application/json' }); res.end(JSON.stringify(body)); };
    if (req.method !== 'GET') return send(405, { detail: 'method' });
    if (req.headers.authorization !== 'Basic ' + Buffer.from('glances:' + PW).toString('base64')) return send(401, { detail: 'Authentication required' });
    const u = new URL(req.url, 'http://x'); const m = /^\/api\/(\d)(\/.*)$/.exec(u.pathname);
    if (!m || m[1] !== apiVer) return send(404, { detail: 'nf' });
    const p = m[2];
    if (p === '/version') return send(200, { version: apiVer + '.0.0' });
    if (p === '/pluginslist') return send(200, ['cpu', 'mem', 'ip', 'cloud', 'processlist']);
    if (p === '/system') return send(200, { os_name: 'Linux', hostname: 'prodbox', linux_distro: 'Ubuntu', os_version: '6.1', platform: '64bit' });
    if (p === '/uptime') return send(200, { seconds: 1000 }); if (p === '/core') return send(200, { phys: 2, log: 4 });
    if (p === '/cpu') return send(200, { total: 55.55, user: 40, system: 10, idle: 44.4, iowait: 1, cpucore: 4 });
    if (p === '/percpu') return send(200, { data: [{ cpu_number: 0, total: 50 }, { cpu_number: 1, total: 60 }] });
    if (p === '/mem') return send(200, { total: 1000, used: 500, free: 500, available: 600, percent: 50 }); if (p === '/memswap') return send(200, { total: 100, used: 10, free: 90, percent: 10 });
    if (p === '/load') return send(200, { min1: 1, min5: 2, min15: 3, cpucore: 4 });
    if (p === '/fs') return send(200, { data: [{ mnt_point: '/', device_name: '/dev/a', fs_type: 'ext4', size: 100, used: 90, free: 10, percent: 90 }, { mnt_point: '/secret-data', device_name: '/dev/b', fs_type: 'xfs', size: 100, used: 95, free: 5, percent: 95 }, { mnt_point: '/secret-data/sub', device_name: '/dev/c', fs_type: 'xfs', size: 1, used: 1, free: 0, percent: 99 }] });
    if (p === '/network') return send(200, { data: [{ interface_name: 'eth0', bytes_recv: 10, bytes_sent: 20, bytes_recv_cumul: 100, bytes_sent_cumul: 200, errors_in: 0, address: '10.0.0.5' }] });
    if (p === '/diskio') return send(200, { data: [{ disk_name: 'loop0', read_bytes: 0 }, { disk_name: 'sda', read_bytes: 5, write_bytes: 6 }] });
    if (p === '/sensors') return send(200, { data: [] });
    if (p === '/processlist') return send(200, { data: PROCS });
    if (p === '/containers') return send(200, { data: [{ name: 'web', id: 'abcdef0123456789', image: ['nginx:1'], status: 'running', cpu_percent: 1.2, memory_usage: 5, command: ['run', '--password', SECRET] }, { name: 'vault', id: 'ffff0000ffff0000', image: ['vault:1'], status: 'running' }] });
    if (p === '/alert') return send(200, [{ ts: 't1', plugin: 'cpu', key: null, field: 'total', level: 'warning', previous_level: 'ok', value: 70 }, { ts: 't2', plugin: 'processlist', key: 'payroll-run', field: 'cpu_percent', level: 'critical', previous_level: 'ok', value: 99 }, { ts: 't3', plugin: 'fs', key: '/secret-data', field: 'percent', level: 'critical', previous_level: 'ok', value: 95 }, { ts: 't4', plugin: 'fs', key: '/', field: 'percent', level: 'warning', previous_level: 'ok', value: 90 }]);
    if (p === '/alert/incidents') return send(200, { incidents: [{ plugin: 'fs', key: '/secret-data', field: 'percent', level: 'critical', peak_level: 'critical', begin: 'b', end: null, ongoing: true }, { plugin: 'cpu', key: null, field: 'total', level: 'warning', peak_level: 'warning', begin: 'b', end: 'e', ongoing: false }] });
    if (/^\/(cpu|mem|memswap|load)\/history$/.test(p)) return send(200, { timestamps: [1, 2], series: { total: [1.234, 2.345] } });
    if (p === '/config' || p === '/args') return send(200, { outputs: { password: 'x' } });
    return send(404, { detail: 'nf' });
  });
  return new Promise((resolve) => srv.listen(0, '127.0.0.1', () => resolve({ srv, url: `http://127.0.0.1:${srv.address().port}` })));
}
async function setup(extra = {}) {
  apiVer = '5';
  const up = await upstream();
  const upstreamEnv = { GLANCES_BASE_URL: up.url, GLANCES_USERNAME: 'glances', GLANCES_PASSWORD: PW, ...extra };
  const app = createApp({ upstreamEnv, env: {}, dataDir: null, users: testUsers(kit), clients: kit.loadClients({}) });
  const s = await listen(app); const tok = await token(s.base, { user: 'reader', scope: 'read' });
  return { up, s, tok, close: () => { s.srv.close(); up.srv.close(); } };
}
const run = async (x, name, body) => { const r = await call(x.s.base, `glances.${name}`, x.tok, body); return { status: r.status, text: await r.text() }; };
const data = (r) => JSON.parse(r.text).data;
const ALL = [['getServerInfo', {}], ['getSystemSummary', {}], ['getCpu', {}], ['listCpuCores', {}], ['getMemory', {}], ['getLoad', {}], ['listFilesystems', {}], ['listNetworkInterfaces', {}], ['listDiskIo', {}], ['listSensors', {}], ['getProcessCount', {}], ['listTopProcesses', { include_command: true, limit: 50 }], ['getProcess', { pid: 12, include_command: true }],
  ['searchProcesses', { query: 'o', include_command: true }], ['listPrograms', {}], ['listContainers', {}], ['listAlerts', {}], ['listIncidents', {}], ['getMetricHistory', { plugin: 'cpu' }]];

test('manifest: 19 read-only tools, no raw plugin pass-through, nothing that kills, stops or configures', () => {
  const t = tools({});
  assert.strictEqual(t.length, 19);
  for (const x of t) { assert.strictEqual(x.required_scope, 'read'); assert.strictEqual(x.input_schema.additionalProperties, false); assert.ok(x.annotations.readOnlyHint); assert.ok(/^glances\.(get|list|search)[A-Z]/.test(x.name)); }
  assert.ok(!t.some((x) => /(kill|stop|start|restart|set|config|raw|plugin$|allStats|create|delete|update)/i.test(x.name.replace('glances.', '').replace('getMetricHistory', ''))));
});

test('no token -> 401; with token tools answer', async () => {
  const x = await setup();
  try {
    assert.strictEqual((await call(x.s.base, 'glances.getCpu', null, {})).status, 401);
    const ok = await run(x, 'getCpu', {}); assert.strictEqual(ok.status, 200); assert.strictEqual(data(ok).total_percent, 55.6);
  } finally { x.close(); }
});

test('command lines: not returned unless asked; then scrubbed (passwords, flags, URL credentials, query tokens); the login never leaves', async () => {
  const x = await setup();
  try {
    let plain = ''; for (const [n, b] of [['listTopProcesses', {}], ['getProcess', { pid: 12 }], ['searchProcesses', { query: 'worker' }], ['listPrograms', {}]]) plain += (await run(x, n, b)).text;
    assert.ok(!plain.includes('"command"') && !plain.includes('--password'));
    let all = ''; for (const [n, b] of ALL) { const r = await run(x, n, b); assert.strictEqual(r.status, 200, n + r.text); all += r.text; }
    for (const bad of [SECRET, PW, '10.0.0.5', 'u:']) assert.ok(!all.includes(bad), bad);
    const w = data(await run(x, 'getProcess', { pid: 12, include_command: true })); assert.ok(w.command.includes('--password=[redacted]') && w.command.includes('h.example') && !w.command.includes('token='));
    assert.ok(all.includes('nginx'));
  } finally { x.close(); }
});

test('only GET to the allow-list; never /config, /args or a POST route; the login goes only in the Authorization header', async () => {
  const x = await setup();
  try {
    seen.length = 0; for (const [n, b] of ALL) await run(x, n, b);
    assert.ok(seen.length > 20);
    for (const s of seen) { assert.strictEqual(s.method, 'GET'); assert.ok(!s.url.includes(PW)); assert.ok(/^\/api\/5\/(version|pluginslist|system|uptime|core|cpu|percpu|mem|memswap|load|fs|network|diskio|sensors|processcount|processlist|containers|alert|alert\/incidents|(cpu|mem|memswap|load)\/history)(\?|$)/.test(s.url), s.url); }
  } finally { x.close(); }
});

test('Glances 4 (/api/4) is detected when /api/5 does not exist', async () => {
  const x = await setup();
  try { apiVer = '4'; seen.length = 0; const r = await run(x, 'getCpu', {}); assert.strictEqual(r.status, 200); assert.ok(seen.some((s) => s.url.startsWith('/api/4/cpu'))); } finally { x.close(); }
});

test('hide-lists: processes (name / user: / cmd:), containers, mounts vanish from lists, counts, search, alerts, incidents and by pid (404)', async () => {
  const x = await setup({ GLANCES_HIDDEN_PROCESSES: 'payroll-run,user:finance,cmd:--month', GLANCES_HIDDEN_CONTAINERS: 'vault', GLANCES_HIDDEN_MOUNTS: '/secret-data', GLANCES_HIDE_HOSTNAME: 'true' });
  try {
    assert.strictEqual(data(await run(x, 'getProcessCount', {})).total, 4);
    assert.deepStrictEqual(data(await run(x, 'listTopProcesses', { sort_by: 'pid' })).processes.map((p) => p.name), ['nginx', 'worker', 'cron', 'sleeper']);
    assert.strictEqual(data(await run(x, 'getSystemSummary', {})).process_count, 4);
    for (const w of ['payroll', 'finance', 'backup', 'hr']) assert.strictEqual(data(await run(x, 'searchProcesses', { query: w })).total, 0, w);
    for (const pid of [13, 15, 999]) assert.strictEqual((await run(x, 'getProcess', { pid })).status, 404);
    assert.ok(!(await run(x, 'listPrograms', {})).text.match(/payroll|backup/));
    assert.deepStrictEqual(data(await run(x, 'listContainers', {})).containers.map((c) => c.name), ['web']);
    assert.deepStrictEqual(data(await run(x, 'listFilesystems', {})).filesystems.map((f) => f.mount), ['/']);
    const al = (await run(x, 'listAlerts', {})).text; assert.ok(!/payroll|secret-data/.test(al)); assert.strictEqual(data(await run(x, 'listAlerts', {})).total, 2);
    const inc = data(await run(x, 'listIncidents', {})); assert.strictEqual(inc.total, 1); assert.strictEqual(inc.ongoing, 0);
    assert.ok(!(await run(x, 'getServerInfo', {})).text.includes('prodbox'));
    assert.ok(!(await run(x, 'getSystemSummary', {})).text.includes('secret-data'));
    const y = await setup(); try { assert.strictEqual(data(await run(y, 'getProcessCount', {})).total, 6); assert.ok((await run(y, 'getServerInfo', {})).text.includes('prodbox')); } finally { y.close(); }
  } finally { x.close(); }
});

test('operator literal values are blanked; loop devices and public-info plugins are not offered', async () => {
  const x = await setup({ GLANCES_REDACT_VALUES: 'daemon' });
  try {
    const t = (await run(x, 'listTopProcesses', { include_command: true })).text; assert.ok(!/daemon/.test(t) && t.includes('[redacted] off'));
    assert.ok(!(await run(x, 'listDiskIo', {})).text.includes('loop0'));
    const info = (await run(x, 'getServerInfo', {})).text; assert.ok(!info.includes('"ip"') && !info.includes('cloud'));
  } finally { x.close(); }
});

test('validation: odd values and unknown parameters are refused before any upstream call', async () => {
  const x = await setup();
  try {
    await run(x, 'getCpu', {}); seen.length = 0;
    for (const [n, b] of [['getProcess', {}], ['getProcess', { pid: 0 }], ['getProcess', { pid: 'a' }], ['getProcess', { pid: 1, include_command: 'yes' }], ['listTopProcesses', { sort_by: 'cmdline' }], ['listTopProcesses', { limit: 51 }], ['searchProcesses', {}], ['searchProcesses', { query: '' }], ['searchProcesses', { query: 'x'.repeat(101) }],
      ['getMetricHistory', { plugin: 'config' }], ['getMetricHistory', { plugin: 'cpu', field: 'a/b' }], ['getMetricHistory', { plugin: 'cpu', points: 201 }], ['listAlerts', { limit: 101 }], ['listPrograms', { sort_by: 'x' }], ['listFilesystems', { limit: 0 }], ['getCpu', { evil: 1 }]]) {
      const r = await run(x, n, b); assert.strictEqual(r.status, 422, `${n} ${JSON.stringify(b)} -> ${r.status}`);
    }
    assert.deepStrictEqual(seen.map((s) => s.url), []);
  } finally { x.close(); }
});

test('upstream errors are generic (no upstream text, no secret)', async () => {
  const x = await setup({ GLANCES_PASSWORD: 'wrong-password' });
  try { const r = await run(x, 'getCpu', {}); assert.strictEqual(r.status, 502); assert.ok(!r.text.includes('wrong-password')); } finally { x.close(); }
});

test('helpers', () => {
  const s = makeScrub(['my-literal-secret']);
  assert.ok(!s('curl https://u:pw@h.example/p?token=abc').includes('pw')); assert.ok(!s('x --password hunter22 y').includes('hunter22')); assert.ok(!s('x my-literal-secret y').includes('my-literal-secret'));
  assert.strictEqual(s('nginx -g daemon off;'), 'nginx -g daemon off;');
  assert.throws(() => v.field('A/b')); assert.strictEqual(v.int('5', 'n', 1, 9), 5);
});
