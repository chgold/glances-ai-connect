'use strict';
/**
 * Glances upstream client (Glances 5.x REST API, /api/5; /api/4 of Glances 4 answers the same shapes for most plugins). READ ONLY: GET requests to a fixed allow-list of paths, nothing else can be sent.
 * Glances' own POST routes (/api/5/processes/sort/<key>, /api/5/llm_reporter/request, /api/5/token) are never called.
 *
 * ENV (operator only, never taken from a tool call):
 *   GLANCES_BASE_URL          e.g. http://127.0.0.1:61208
 *   GLANCES_USERNAME / GLANCES_PASSWORD   optional HTTP Basic login (Glances: [outputs] username / password); memory only, sent only as the Authorization header, never returned, logged or put into an error message
 *   GLANCES_HIDDEN_PROCESSES  optional, comma separated rules: `name` (process name, exact, case-insensitive), `user:NAME` (every process of that user), `cmd:TEXT` (command line contains TEXT).
 *                             Hidden processes vanish from every list, count, search and summary; by pid they answer 404 like a missing one.
 *   GLANCES_HIDDEN_CONTAINERS optional, comma separated container names: hidden the same way
 *   GLANCES_HIDDEN_MOUNTS     optional, comma separated mount points (a path prefix): hidden file systems
 *   GLANCES_REDACT_VALUES     optional, comma separated literal secrets that are blanked wherever they appear in a returned text
 *   GLANCES_HIDE_HOSTNAME     "true" = the host name is not returned
 *
 * WHAT GLANCES EXPOSES (verified live, Deep Research round 2): the WHOLE host - every process of every user with its full command line (argv as a list: --password flags, tokens, URLs with credentials), container commands, mount points.
 * Glances has no roles and no per-item access control; the sidecar is the filter: command lines are returned only on request (include_command), every returned text is scrubbed (URL credentials / query, Bearer, --password flags,
 * key=value secrets, long random strings, GLANCES_REDACT_VALUES), the hide-lists remove items AND recompute totals (Glances' process counts include hidden processes). NEVER requested or returned: /config and /args (configuration),
 * public IP / cloud / wifi plugins, POST routes, the raw processlist or programlist (cmdline), SMART / RAID data. Redirects are never followed; answers are size-capped; timeouts everywhere.
 */
const fetch = require('node-fetch');

const TIMEOUT_MS = 15000;
const MAX_BYTES = 12 * 1024 * 1024;
const fail = (message, code, statusCode) => Object.assign(new Error(message), { code, statusCode });
const bad = (m) => fail(m, 'validation_error', 422);
const notFound = () => fail('Not found', 'not_found', 404);

const v = {
  text(val, k, max = 100, min = 1) {
    if (typeof val !== 'string' || val.length < min || val.length > max) throw bad(`${k} must be a string of ${min} to ${max} characters`);
    if (/[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]/.test(val)) throw bad(`${k} contains control characters`); // eslint-disable-line no-control-regex
    return val;
  },
  int(val, k, min, max) { const n = typeof val === 'string' && /^-?\d{1,9}$/.test(val) ? Number(val) : val; if (!Number.isInteger(n) || n < min || n > max) throw bad(`${k} must be an integer ${min}..${max}`); return n; },
  bool(val, k) { if (typeof val !== 'boolean') throw bad(`${k} must be true or false`); return val; },
  oneOf(val, k, list) { if (!list.includes(val)) throw bad(`${k} must be one of ${list.join(', ')}`); return val; },
  field(val, k = 'field') { if (typeof val !== 'string' || !/^[a-z_0-9]{1,40}$/.test(val)) throw bad(`${k} must be a field name (lower case letters, digits, underscore)`); return val; },
};
const arr = (x) => (Array.isArray(x) ? x : x === undefined || x === null ? [] : [x]);
const cap = (s, n) => (typeof s === 'string' && s.length > n ? s.slice(0, n) + '…' : s);
const round = (n, d = 1) => (typeof n === 'number' && Number.isFinite(n) ? Math.round(n * 10 ** d) / 10 ** d : undefined);
const SECRETY = '(?:token|secret|passw(?:or)?d|passwd|pwd|pass|api[_-]?key|apikey|access[_-]?key|private[_-]?key|credential|auth(?:orization)?|signature|session|cookie|bearer|jwt|salt|dsn)';

/** scrubber for texts / command lines: operator literals, URL credentials + query, Bearer, secret-looking flags and key=value pairs, "token abc" pairs, well known token formats, long random strings. */
function makeScrub(literals = []) {
  const lits = literals.filter((x) => typeof x === 'string' && x.length >= 4).sort((a, b) => b.length - a.length);
  const esc = (s) => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  const litRe = lits.length ? new RegExp(lits.map(esc).join('|'), 'g') : null;
  return function scrub(s, max = 300) {
    let t = String(s === undefined || s === null ? '' : s);
    if (litRe) t = t.replace(litRe, '[redacted]');
    t = t.replace(/\b([a-z][a-z0-9+.-]*):\/\/[^\s"'<>\\)\]]+/gi, (m) => { try { const u = new URL(m); return `${u.protocol}//${u.hostname}${u.port ? ':' + u.port : ''}/[redacted]`; } catch (_e) { return '[url]'; } });
    t = t.replace(/\b(bearer|basic|token)\s+[A-Za-z0-9._~+/=-]{8,}/gi, '$1 [redacted]');
    t = t.replace(new RegExp(`(--?[\\w-]*${SECRETY}[\\w-]*)(?:=|\\s+)(?:"[^"]*"|'[^']*'|[^\\s"';&]+)`, 'gi'), '$1=[redacted]');
    t = t.replace(new RegExp(`(["']?[\\w.-]*${SECRETY}[\\w.-]*["']?)(\\s*[=:]\\s*)(?!\\[redacted\\])(?:"[^"]*"|'[^']*'|[^\\s"',;&}\\]]+)`, 'gi'), '$1$2[redacted]');
    t = t.replace(new RegExp(`\\b(${SECRETY})(\\s+)(?!\\[redacted\\])([^\\s"',;&]{6,})`, 'gi'), (m, k, sp, val) => (/\d/.test(val) || val.length >= 12 ? `${k}${sp}[redacted]` : m));
    t = t.replace(/\b(?:gh[pousr]_[A-Za-z0-9]{20,}|xox[abprs]-[A-Za-z0-9-]{10,}|sk-[A-Za-z0-9_-]{16,}|AKIA[0-9A-Z]{12,}|eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*)/g, '[redacted]');
    t = t.replace(/\b(?=[A-Za-z0-9_+/=-]*\d)(?=[A-Za-z0-9_+/=-]*[A-Za-z])[A-Za-z0-9_+/=-]{24,}\b/g, '[redacted]');
    return cap(t, max);
  };
}

const HISTORY = ['cpu', 'mem', 'memswap', 'load'];

function createClient(env = process.env) {
  const list = (k, lower = true) => String(env[k] || '').split(',').map((s) => s.trim()).filter(Boolean).map((s) => (lower ? s.toLowerCase() : s));
  const cfg = () => {
    const rules = list('GLANCES_HIDDEN_PROCESSES');
    return {
      base: String(env.GLANCES_BASE_URL || '').replace(/\/+$/, ''), user: env.GLANCES_USERNAME || '', password: env.GLANCES_PASSWORD || '',
      hideNames: new Set(rules.filter((r) => !/^(user|cmd):/.test(r))), hideUsers: new Set(rules.filter((r) => r.startsWith('user:')).map((r) => r.slice(5))), hideCmds: rules.filter((r) => r.startsWith('cmd:')).map((r) => r.slice(4)).filter(Boolean),
      hideContainers: new Set(list('GLANCES_HIDDEN_CONTAINERS')), hideMounts: list('GLANCES_HIDDEN_MOUNTS', false), literals: list('GLANCES_REDACT_VALUES', false), hideHostname: String(env.GLANCES_HIDE_HOSTNAME || '').toLowerCase() === 'true',
    };
  };
  const scrubber = () => makeScrub(cfg().literals);
  const ALLOWED = [
    /^\/version$/, /^\/pluginslist$/, /^\/system$/, /^\/uptime$/, /^\/core$/, /^\/cpu$/, /^\/percpu$/, /^\/mem$/, /^\/memswap$/, /^\/load$/, /^\/fs$/, /^\/network$/, /^\/diskio$/, /^\/sensors$/,
    /^\/processcount$/, /^\/processlist$/, /^\/containers$/, /^\/alert$/, /^\/alert\/incidents$/, new RegExp(`^/(${HISTORY.join('|')})/history$`),
  ];
  async function get(p, query) {
    const c = cfg();
    if (!c.base) throw fail('GLANCES_BASE_URL is not configured', 'config_error', 500);
    if (!ALLOWED.some((re) => re.test(p))) throw fail('internal: path not allowed', 'internal_error', 500);
    const baseUrl = new URL(c.base);
    const q = new URLSearchParams();
    for (const [k, val] of Object.entries(query || {})) if (val !== undefined && val !== null) q.set(k, String(val));
    // Glances 5 serves /api/5, Glances 4 serves /api/4; the major version is discovered once with a fixed probe order
    const api = await apiPrefix(c);
    const parsed = new URL(c.base + api + p + (q.toString() ? `?${q}` : ''));
    if (parsed.pathname !== baseUrl.pathname.replace(/\/+$/, '') + api + p || parsed.origin !== baseUrl.origin) throw bad('refused: the request path would leave the intended API endpoint');
    return fetchJson(c, parsed.toString());
  }
  let prefix = { base: '', value: '', at: 0 };
  async function apiPrefix(c) {
    if (prefix.base === c.base && prefix.value && Date.now() - prefix.at < 600000) return prefix.value;
    for (const cand of ['/api/5', '/api/4']) {
      try { await fetchJson(c, c.base + cand + '/version'); prefix = { base: c.base, value: cand, at: Date.now() }; return cand; } catch (e) { if (e.code !== 'not_found') throw e; }
    }
    throw fail('Glances answered neither /api/5 nor /api/4', 'glances_error', 502);
  }
  async function fetchJson(c, url) {
    const headers = { Accept: 'application/json' };
    if (c.user && c.password) headers.Authorization = 'Basic ' + Buffer.from(`${c.user}:${c.password}`).toString('base64');
    const ctl = new AbortController(); const timer = setTimeout(() => ctl.abort(), TIMEOUT_MS);
    let res;
    try { res = await fetch(url, { method: 'GET', redirect: 'manual', signal: ctl.signal, headers }); } catch (e) { clearTimeout(timer); throw fail(e.name === 'AbortError' ? 'Glances did not answer in time' : 'Glances is not reachable', 'glances_unreachable', 502); }
    try {
      if ([301, 302, 303, 307, 308].includes(res.status)) throw fail(`Glances answered a redirect (${res.status})`, 'glances_error', 502);
      const chunks = []; let n = 0; let over = false;
      await new Promise((resolve, reject) => {
        res.body.on('data', (d) => { if (over) return; if (n + d.length > MAX_BYTES) { over = true; res.body.destroy(); reject(fail(`Glances answer is larger than ${MAX_BYTES} bytes`, 'too_large', 413)); return; } n += d.length; chunks.push(d); });
        res.body.on('end', resolve); res.body.on('close', resolve); res.body.on('error', (e) => (over ? resolve() : reject(e)));
      });
      const text = Buffer.concat(chunks).toString('utf8');
      if (res.status === 401) throw fail('Glances refused the login', 'upstream_auth_error', 502);
      if (res.status === 403) throw fail('Glances refused the request', 'upstream_forbidden', 502);
      if (res.status === 404) throw notFound();
      if (res.status !== 200) throw fail(`Glances answered HTTP ${res.status}`, 'glances_error', 502);
      try { return text ? JSON.parse(text) : null; } catch (_e) { throw fail('Glances answered a non-JSON body', 'glances_error', 502); }
    } catch (e) { if (e.code) throw e; throw fail('Glances answer could not be read', 'glances_error', 502); } finally { clearTimeout(timer); }
  }
  const cmdOf = (p) => (Array.isArray(p.cmdline) ? p.cmdline.join(' ') : String(p.cmdline || ''));
  const procHidden = (c, p) => c.hideNames.has(String(p.name || '').toLowerCase()) || c.hideUsers.has(String(p.username || '').toLowerCase()) || (c.hideCmds.length > 0 && c.hideCmds.some((t) => cmdOf(p).toLowerCase().includes(t.toLowerCase())));
  /** visible processes + how many were hidden. */
  async function processes() {
    const c = cfg(); const j = await get('/processlist');
    const all = arr(j && j.data); const shown = all.filter((p) => !procHidden(c, p));
    return { all: shown, hiddenCount: all.length - shown.length, total: all.length };
  }
  const mountHidden = (c, mp) => c.hideMounts.some((h) => String(mp || '') === h || String(mp || '').startsWith(h.endsWith('/') ? h : h + '/'));
  return { cfg, get, scrub: (s, m) => scrubber()(s, m), processes, procHidden, mountHidden, cmdOf };
}

module.exports = { createClient, v, fail, bad, notFound, arr, cap, round, makeScrub, HISTORY };
