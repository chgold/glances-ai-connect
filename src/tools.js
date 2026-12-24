'use strict';
/**
 * Glances AI Connect - core (free) tools. READ ONLY: every tool has required_scope 'read'. Killing or re-prioritising processes, container start / stop, alert rules, thresholds, config and everything else that changes a host
 * belong to the Pro package (separate; user confirmation there). v1.0.0 had a raw getPlugin tool and returned the whole host (every process with its full command line) with no auth in front.
 * Built against Glances 5.0.0 (REST API /api/5) - Deep Research round 2 of glances-ai-connect; every route was called live (curl-verify file).
 * REDACTION + HIDE-LISTS: see src/services/glancesApi.js. Command lines are returned only on request (include_command) and always scrubbed; hidden processes / containers / mounts are removed and totals are recomputed.
 */
const { v, bad, arr, cap, round, HISTORY } = require('./services/glancesApi');

const intIn = (p, k, def, min, max) => (p[k] === undefined || p[k] === null || p[k] === '' ? def : v.int(p[k], k, min, max));
const S = {
  limit: (def, max) => ({ type: 'integer', description: `how many rows (default ${def}, max ${max})` }),
  page: { type: 'integer', description: 'page number, 1-based (default 1)' },
  cmd: { type: 'boolean', description: 'true = also return the command line (scrubbed of passwords, tokens and URL credentials); default false' },
};
const PSTATUS = { R: 'running', S: 'sleeping', D: 'disk_sleep', Z: 'zombie', T: 'stopped', t: 'tracing_stop', X: 'dead', I: 'idle', W: 'waking', P: 'parked' };

function tools(api) {
  const T = [];
  const add = (name, description, properties, required, handler) => T.push({
    name: `glances.${name}`, description, required_scope: 'read',
    input_schema: { type: 'object', properties, required, additionalProperties: false },
    annotations: { readOnlyHint: true, destructiveHint: false },
    handler: async (params) => {
      const p = params || {};
      for (const k of Object.keys(p)) if (!Object.prototype.hasOwnProperty.call(properties, k) && k !== 'confirmation_id') throw bad(`unknown parameter: ${k}`);
      return handler(p);
    },
  });
  const req = (p, k) => { if (p[k] === undefined || p[k] === null || p[k] === '') throw bad(`${k} is required`); return p[k]; };
  const paging = (p, def = 25) => ({ page: intIn(p, 'page', 1, 1, 100000), size: intIn(p, 'limit', def, 1, 100) });
  const slice = (rows, { page, size }) => rows.slice((page - 1) * size, page * size);
  const sc = (s, m) => api.scrub(s, m);
  const lc = (s) => String(s || '').toLowerCase();
  const num = (x) => (typeof x === 'number' && Number.isFinite(x) ? x : undefined);
  const strip = (o) => { for (const k of Object.keys(o)) if (o[k] === undefined) delete o[k]; return o; };

  const proc = (p, withCmd) => {
    const mi = p.memory_info || {}; const io = Array.isArray(p.io_counters) ? p.io_counters : [];
    const o = strip({ pid: p.pid, name: cap(String(p.name || ''), 100), username: cap(String(p.username || ''), 60), status: PSTATUS[p.status] || String(p.status || ''), cpu_percent: round(p.cpu_percent), memory_percent: round(p.memory_percent), rss_bytes: num(mi.rss), threads: num(p.num_threads), nice: num(p.nice),
      io_read_bytes: num(io[2]), io_write_bytes: num(io[3]) });
    if (withCmd) o.command = sc(api.cmdOf(p), 400);
    return o;
  };
  const containerHidden = (c, x) => c.hideContainers.has(lc(x.name));

  add('getServerInfo', 'Basic facts of the monitored host: Glances version, operating system, kernel, host name (unless the operator hides it), uptime, CPU cores, the Glances plugins that exist, and the number of processes the connection may see.', {}, [], async () => {
    const c = api.cfg();
    const [ver, sys, up, core, plugins, pr] = await Promise.all([api.get('/version'), api.get('/system'), api.get('/uptime'), api.get('/core'), api.get('/pluginslist'), api.processes()]);
    const hidePlugins = new Set(['ip', 'cloud', 'wifi', 'config', 'args']);
    return strip({ glances_version: ver && ver.version, os: sys && sys.os_name, distribution: sys && sys.linux_distro, kernel: sys && sys.os_version, platform: sys && sys.platform, hostname: c.hideHostname ? undefined : sys && sys.hostname, uptime_seconds: up && up.seconds, cpu_cores_logical: core && core.log, cpu_cores_physical: core && core.phys,
      plugins: arr(plugins).filter((x) => !hidePlugins.has(x)), process_count: pr.all.length, hide_list_active: pr.hiddenCount > 0 || c.hideContainers.size > 0 || c.hideMounts.length > 0 || undefined });
  });

  add('getSystemSummary', 'One-call dashboard: CPU, memory, swap, load, uptime, process counts, the fullest file system and the 5 busiest processes (names only).', {}, [], async () => {
    const [cpu, mem, swap, load, up, fs, pr] = await Promise.all([api.get('/cpu'), api.get('/mem'), api.get('/memswap'), api.get('/load'), api.get('/uptime'), api.get('/fs'), api.processes()]);
    const c = api.cfg(); const mounts = arr(fs && fs.data).filter((x) => !api.mountHidden(c, x.mnt_point)).sort((a, b) => (b.percent || 0) - (a.percent || 0));
    const top = [...pr.all].sort((a, b) => (b.cpu_percent || 0) - (a.cpu_percent || 0)).slice(0, 5).map((p) => ({ pid: p.pid, name: cap(String(p.name || ''), 60), cpu_percent: round(p.cpu_percent), memory_percent: round(p.memory_percent) }));
    return strip({ cpu_percent: round(cpu && cpu.total), cpu_iowait_percent: round(cpu && cpu.iowait), memory_percent: round(mem && mem.percent), memory_used_bytes: num(mem && mem.used), memory_total_bytes: num(mem && mem.total), swap_percent: round(swap && swap.percent), load_1min: round(load && load.min1, 2), load_5min: round(load && load.min5, 2), load_15min: round(load && load.min15, 2), cpu_cores: load && load.cpucore,
      uptime_seconds: up && up.seconds, process_count: pr.all.length, process_threads: pr.all.reduce((a, p) => a + (p.num_threads || 0), 0), fullest_filesystem: mounts[0] ? { mount: mounts[0].mnt_point, percent: round(mounts[0].percent) } : undefined, busiest_processes: top });
  });

  add('getCpu', 'CPU usage now: total, user, system, idle, nice, iowait, irq, steal, context switches and interrupts per second.', {}, [], async () => {
    const x = await api.get('/cpu');
    return strip({ total_percent: round(x.total), user_percent: round(x.user), system_percent: round(x.system), idle_percent: round(x.idle), nice_percent: round(x.nice), iowait_percent: round(x.iowait), irq_percent: round(x.irq), steal_percent: round(x.steal), context_switches_per_s: round(x.ctx_switches, 0), interrupts_per_s: round(x.interrupts, 0), cores: x.cpucore });
  });

  add('listCpuCores', 'CPU usage per logical core (total, user, system, idle, iowait).', {}, [], async () => {
    const j = await api.get('/percpu');
    return { count: arr(j && j.data).length, cores: arr(j && j.data).slice(0, 256).map((c) => strip({ core: c.cpu_number, total_percent: round(c.total), user_percent: round(c.user), system_percent: round(c.system), idle_percent: round(c.idle), iowait_percent: round(c.iowait) })) };
  });

  add('getMemory', 'Memory and swap now: total, used, free, available, cached, buffers, percent, swap total / used / percent.', {}, [], async () => {
    const [m, s] = await Promise.all([api.get('/mem'), api.get('/memswap')]);
    return { memory: strip({ total_bytes: num(m.total), used_bytes: num(m.used), free_bytes: num(m.free), available_bytes: num(m.available), cached_bytes: num(m.cached), buffers_bytes: num(m.buffers), percent: round(m.percent) }), swap: strip({ total_bytes: num(s.total), used_bytes: num(s.used), free_bytes: num(s.free), percent: round(s.percent) }) };
  });

  add('getLoad', 'System load average over 1, 5 and 15 minutes and the number of CPU cores (load above the core count means waiting work).', {}, [], async () => {
    const x = await api.get('/load');
    return { load_1min: round(x.min1, 2), load_5min: round(x.min5, 2), load_15min: round(x.min15, 2), cpu_cores: x.cpucore, load_per_core_5min: x.cpucore ? round(x.min5 / x.cpucore, 2) : undefined };
  });

  add('listFilesystems', 'Mounted file systems: mount point, device, type, size, used, free, percent used. Mount points on the operator\'s hide-list are removed. Fullest first.', { limit: S.limit(50, 100) }, [], async (p) => {
    const n = intIn(p, 'limit', 50, 1, 100); const j = await api.get('/fs'); const c = api.cfg();
    const rows = arr(j && j.data).filter((x) => !api.mountHidden(c, x.mnt_point)).sort((a, b) => (b.percent || 0) - (a.percent || 0));
    return { total: rows.length, filesystems: rows.slice(0, n).map((x) => strip({ mount: x.mnt_point, device: cap(String(x.device_name || ''), 100), type: x.fs_type, size_bytes: num(x.size), used_bytes: num(x.used), free_bytes: num(x.free), percent: round(x.percent) })) };
  });

  add('listNetworkInterfaces', 'Network interfaces: current receive / send rate and totals since boot in bytes, errors and drops. (IP addresses are not returned.)', {}, [], async () => {
    const j = await api.get('/network');
    return { count: arr(j && j.data).length, interfaces: arr(j && j.data).slice(0, 100).map((x) => strip({ name: x.interface_name, receive_bytes_per_s: round(x.bytes_recv, 0), send_bytes_per_s: round(x.bytes_sent, 0), received_total_bytes: num(x.bytes_recv_cumul), sent_total_bytes: num(x.bytes_sent_cumul), errors_in: num(x.errors_in), errors_out: num(x.errors_out), dropped_in: num(x.dropped_in), dropped_out: num(x.dropped_out), speed_mbps: num(x.speed), is_up: x.is_up })) };
  });

  add('listDiskIo', 'Disk input / output: read and write bytes and operations per second and totals since boot, per disk.', { limit: S.limit(50, 100) }, [], async (p) => {
    const n = intIn(p, 'limit', 50, 1, 100); const j = await api.get('/diskio');
    const rows = arr(j && j.data).filter((x) => !/^(loop|ram)\d*/.test(String(x.disk_name || '')));
    return { total: rows.length, disks: rows.slice(0, n).map((x) => strip({ disk: x.disk_name, read_bytes_per_s: round(x.read_bytes, 0), write_bytes_per_s: round(x.write_bytes, 0), read_ops_per_s: round(x.read_count, 1), write_ops_per_s: round(x.write_count, 1), read_total_bytes: num(x.read_bytes_cumul), write_total_bytes: num(x.write_bytes_cumul) })) };
  });

  add('listSensors', 'Hardware sensors (temperatures, fan speeds, battery): label, value, unit. Empty on hosts without sensors (virtual machines, containers).', {}, [], async () => {
    const j = await api.get('/sensors');
    return { count: arr(j && j.data).length, sensors: arr(j && j.data).slice(0, 100).map((x) => strip({ label: cap(String(x.label || ''), 100), value: num(x.value), unit: x.unit, type: x.type, warning: num(x.warning), critical: num(x.critical) })) };
  });

  add('getProcessCount', 'How many processes and threads run, by state, counted from the processes this connection may see (hidden processes are not counted; Glances\' own totals include them).', {}, [], async () => {
    const pr = await api.processes(); const by = {};
    for (const p of pr.all) { const s = PSTATUS[p.status] || String(p.status || 'unknown'); by[s] = (by[s] || 0) + 1; }
    return { total: pr.all.length, threads: pr.all.reduce((a, p) => a + (p.num_threads || 0), 0), by_status: by };
  });

  add('listTopProcesses', 'The busiest processes right now, sorted by CPU, memory, name or pid: name, user, state, CPU %, memory %, resident memory, threads. The command line is returned only with include_command and is scrubbed of passwords, tokens and URL credentials. Hidden processes are removed.', {
    sort_by: { type: 'string', enum: ['cpu', 'memory', 'name', 'pid'], description: 'default cpu' }, limit: S.limit(10, 50), include_command: S.cmd,
  }, [], async (p) => {
    const sort = p.sort_by === undefined ? 'cpu' : v.oneOf(p.sort_by, 'sort_by', ['cpu', 'memory', 'name', 'pid']); const n = intIn(p, 'limit', 10, 1, 50); const withCmd = p.include_command === undefined ? false : v.bool(p.include_command, 'include_command');
    const pr = await api.processes(); const rows = [...pr.all];
    const key = { cpu: (a, b) => (b.cpu_percent || 0) - (a.cpu_percent || 0), memory: (a, b) => (b.memory_percent || 0) - (a.memory_percent || 0), name: (a, b) => String(a.name).localeCompare(String(b.name)), pid: (a, b) => a.pid - b.pid }[sort];
    return { sort_by: sort, total: rows.length, processes: rows.sort(key).slice(0, n).map((x) => proc(x, withCmd)) };
  });

  add('getProcess', 'One process by pid: name, user, state, CPU %, memory %, resident memory, threads, I/O. The command line only with include_command (scrubbed). A hidden or unknown pid answers 404.', { pid: { type: 'integer', description: 'process id' }, include_command: S.cmd }, ['pid'], async (p) => {
    const pid = v.int(req(p, 'pid'), 'pid', 1, 4194304); const withCmd = p.include_command === undefined ? false : v.bool(p.include_command, 'include_command');
    const pr = await api.processes(); const hit = pr.all.find((x) => x.pid === pid);
    if (!hit) throw Object.assign(new Error('Not found'), { code: 'not_found', statusCode: 404 });
    return proc(hit, withCmd);
  });

  add('searchProcesses', 'Find processes by words in the process NAME or USER (plain text, case-insensitive). Command lines are not searched, so a secret in an argument can not be found by guessing it.', {
    query: { type: 'string', description: 'words in the name or user name, 1 to 100 characters' }, limit: S.limit(25, 100), page: S.page, include_command: S.cmd,
  }, ['query'], async (p) => {
    const q = lc(v.text(req(p, 'query'), 'query', 100)); const pg = paging(p); const withCmd = p.include_command === undefined ? false : v.bool(p.include_command, 'include_command');
    const pr = await api.processes(); const rows = pr.all.filter((x) => lc(`${x.name} ${x.username}`).includes(q));
    return { page: pg.page, page_size: pg.size, total: rows.length, count: slice(rows, pg).length, processes: slice(rows, pg).map((x) => proc(x, withCmd)) };
  });

  add('listPrograms', 'Processes grouped by program name: how many instances, total CPU %, total memory %, threads. Computed from the processes this connection may see.', { sort_by: { type: 'string', enum: ['cpu', 'memory', 'count', 'name'], description: 'default cpu' }, limit: S.limit(15, 50) }, [], async (p) => {
    const sort = p.sort_by === undefined ? 'cpu' : v.oneOf(p.sort_by, 'sort_by', ['cpu', 'memory', 'count', 'name']); const n = intIn(p, 'limit', 15, 1, 50);
    const pr = await api.processes(); const g = {};
    for (const x of pr.all) { const k = String(x.name || ''); const e = g[k] || (g[k] = { name: cap(k, 100), instances: 0, cpu_percent: 0, memory_percent: 0, threads: 0 }); e.instances += 1; e.cpu_percent += x.cpu_percent || 0; e.memory_percent += x.memory_percent || 0; e.threads += x.num_threads || 0; }
    const rows = Object.values(g).map((e) => ({ ...e, cpu_percent: round(e.cpu_percent), memory_percent: round(e.memory_percent) }));
    const key = { cpu: (a, b) => b.cpu_percent - a.cpu_percent, memory: (a, b) => b.memory_percent - a.memory_percent, count: (a, b) => b.instances - a.instances, name: (a, b) => a.name.localeCompare(b.name) }[sort];
    return { sort_by: sort, total_programs: rows.length, programs: rows.sort(key).slice(0, n) };
  });

  add('listContainers', 'Containers seen by Glances (Docker / Podman): name, id, image, state, uptime, CPU %, memory. The container command line, environment and ports are not returned. Containers on the operator\'s hide-list are removed.', { limit: S.limit(50, 100) }, [], async (p) => {
    const n = intIn(p, 'limit', 50, 1, 100); const j = await api.get('/containers'); const c = api.cfg();
    const rows = arr(j && j.data).filter((x) => !containerHidden(c, x));
    return { total: rows.length, containers: rows.slice(0, n).map((x) => strip({ name: cap(String(x.name || ''), 100), id: cap(String(x.id || '').slice(0, 12), 12), image: cap(sc(Array.isArray(x.image) ? x.image.join(',') : String(x.image || ''), 150), 150), status: x.status, uptime: x.uptime, cpu_percent: round(x.cpu_percent !== undefined ? x.cpu_percent : x.cpu && x.cpu.total), memory_usage_bytes: num(x.memory_usage !== undefined ? x.memory_usage : x.memory && x.memory.usage) })) };
  });

  add('listAlerts', 'Recent Glances alerts (CPU, memory, load, file system, ...): time, plugin, item, field, level, previous level, value. Alerts about hidden processes, containers and mounts are removed.', { limit: S.limit(30, 100) }, [], async (p) => {
    const n = intIn(p, 'limit', 30, 1, 100); const j = await api.get('/alert'); const c = api.cfg();
    const rows = arr(j).filter((a) => { const k = lc(a.key); return !(k && (c.hideNames.has(k) || c.hideContainers.has(k) || api.mountHidden(c, a.key))); });
    return { total: rows.length, alerts: rows.slice(-n).reverse().map((a) => strip({ time: a.ts, plugin: a.plugin, item: a.key ? sc(a.key, 100) : undefined, field: a.field, level: a.level, previous_level: a.previous_level, value: typeof a.value === 'number' ? round(a.value, 2) : undefined })) };
  });

  add('listIncidents', 'Alert incidents (an alert level that began and ended, or is still ongoing): plugin, item, field, peak level, begin, end, ongoing. Incidents about hidden items are removed.', { limit: S.limit(30, 100) }, [], async (p) => {
    const n = intIn(p, 'limit', 30, 1, 100); const j = await api.get('/alert/incidents'); const c = api.cfg();
    const rows = arr(j && j.incidents).filter((a) => { const k = lc(a.key); return !(k && (c.hideNames.has(k) || c.hideContainers.has(k) || api.mountHidden(c, a.key))); });
    return { total: rows.length, ongoing: rows.filter((a) => a.ongoing).length, incidents: rows.slice(-n).reverse().map((a) => strip({ plugin: a.plugin, item: a.key ? sc(a.key, 100) : undefined, field: a.field, level: a.level, peak_level: a.peak_level, begin: a.begin, end: a.end || undefined, ongoing: !!a.ongoing })) };
  });

  add('getMetricHistory', 'Recent history (about one sample every 2 seconds, kept in memory by Glances) of cpu, mem, memswap or load: timestamps and one series per field.', {
    plugin: { type: 'string', enum: HISTORY, description: 'cpu, mem, memswap or load' }, field: { type: 'string', description: 'one field of that plugin (for example total, percent, min5); default all' }, points: { type: 'integer', description: 'how many recent samples (default 30, max 200)' },
  }, ['plugin'], async (p) => {
    const plugin = v.oneOf(req(p, 'plugin'), 'plugin', HISTORY); const field = p.field === undefined ? undefined : v.field(p.field); const nb = intIn(p, 'points', 30, 1, 200);
    const j = await api.get(`/${plugin}/history`, { nb, field });
    const series = {}; for (const [k, vals] of Object.entries((j && j.series) || {}).slice(0, 20)) series[cap(k, 40)] = arr(vals).map((x) => round(x, 2));
    return { plugin, samples: arr(j && j.timestamps).length, timestamps: arr(j && j.timestamps).map((t) => new Date(t * 1000).toISOString()), series };
  });

  return T;
}

module.exports = { tools };
