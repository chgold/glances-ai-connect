'use strict';
/**
 * Glances AI Connect - Servio sidecar for Glances (system monitoring, Python), over its REST API (v5, /api/5; Glances 4 /api/4 is detected too).
 *
 * 2.0.0 is a rewrite (Deep Research round 2, 2026-12-24). 1.x had no inbound auth (anyone who reached the port could read the whole host: every process of every user with its full command line, container commands, mount points),
 * listened on 0.0.0.0, used the old /api/4 prefix only (Glances 5 serves /api/5), returned raw answers and offered a raw getPlugin / getAllStats pass-through. Now:
 *   - inbound: OAuth 2 + PKCE, scope check, per-user rate limit, 127.0.0.1 bind (servio-sidecar-kit 1.2.0, vendored in src/lib);
 *   - upstream: src/services/glancesApi.js - GET only, fixed path allow-list, final URL re-checked, timeouts, size caps, never /config /args or any POST route, the login in memory only;
 *   - privacy: command lines only on request and always scrubbed (passwords, tokens, URL credentials, long random strings), operator hide-lists for processes / containers / mounts with totals recomputed, no raw pass-through;
 *   - core = 19 READ tools (src/tools.js). Process kill / priority, container start / stop, alert rules, config: Pro. No tool takes a URL.
 * Run: GLANCES_BASE_URL=... [GLANCES_USERNAME=... GLANCES_PASSWORD=...] [GLANCES_HIDDEN_PROCESSES=name,user:x,cmd:text] [GLANCES_HIDDEN_CONTAINERS=a,b] [GLANCES_HIDDEN_MOUNTS=/secret] [GLANCES_REDACT_VALUES=s1,s2] [GLANCES_HIDE_HOSTNAME=true] SERVIO_PUBLIC_URL=https://... SERVIO_USERS_FILE=... node src/index.js   (listens on 127.0.0.1:${PORT:-3244})
 */
const express = require('express');
const { createServio, listen } = require('./lib/servio-sidecar-kit');
const { createClient } = require('./services/glancesApi');
const { tools } = require('./tools');

const PORT = 3244;

function createApp(opts = {}) {
  const api = opts.api || createClient(opts.upstreamEnv || process.env);
  const servio = createServio({
    slug: 'glances-ai-connect',
    name: 'Glances AI Connect',
    version: require('../package.json').version,
    description: 'Glances system monitoring (CPU, memory, load, disks, network, processes, containers, alerts) as read-only Servio tools; command lines redacted, hide-lists for processes, containers and mounts',
    tools: tools(api),
    port: PORT,
    env: opts.env,
    dataDir: opts.dataDir,
    users: opts.users,
    clients: opts.clients,
    execute: async (tool, params) => tool.handler(params || {}),
  });
  return servio.mount(express(), express);
}

if (require.main === module) {
  listen(createApp(), { port: Number(process.env.PORT || PORT), label: 'Glances AI Connect' });
}

module.exports = { createApp };
