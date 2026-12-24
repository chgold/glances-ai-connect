# Glances AI Connect (2.0.0)

Servio sidecar that lets an AI agent (goldnat, Claude, ChatGPT ...) **read** a [Glances](https://nicolargo.github.io/glances/) system monitor (5.x REST API `/api/5`; Glances 4 `/api/4` is detected too).
Free core = **19 read-only tools** (`glances.*`): server info, one-call summary, CPU (and per core), memory, load, file systems, network interfaces, disk I/O, sensors, process counts, top processes, one process, process search, programs, containers, alerts, incidents and metric history.
Killing or re-prioritising processes, starting / stopping containers, alert thresholds and configuration belong to the Pro package (user confirmation needed there).

## Privacy and security
- Glances shows the **whole host**: every process of every user with its full command line (as a list of arguments), container commands, mount points. It has one login and no roles. The sidecar is the filter:
  - **Command lines** are returned only with `include_command: true` and are always scrubbed of URL credentials and query strings, Bearer values, `--password` / `--token` style flags, `key=value` secrets, "token abc" pairs and long random strings. `GLANCES_REDACT_VALUES` adds exact values.
  - **Search** matches process name and user only, never the command line, so a secret in an argument cannot be found by guessing.
  - **Hide-lists:** `GLANCES_HIDDEN_PROCESSES` (`name`, `user:NAME`, `cmd:TEXT`), `GLANCES_HIDDEN_CONTAINERS`, `GLANCES_HIDDEN_MOUNTS`, `GLANCES_HIDE_HOSTNAME=true`. Hidden items vanish from every list, count, program group, alert and incident, and by pid answer 404 like a missing process. Totals are **recomputed** (Glances' own process counts include hidden processes).
  - No raw plugin pass-through. Never requested: `/config`, `/args`, the raw process list, any POST route (`processes/sort`, `llm_reporter`, `token`), the public-IP / cloud / wifi plugins. IP addresses of interfaces are not returned.
- Upstream: GET only, a fixed allow-list of paths, final URL re-checked, redirects refused, answers size-capped, timeouts. The login (HTTP Basic) stays in memory.
- Inbound: OAuth 2 + PKCE and a scope check (servio-sidecar-kit 1.2.0), per-user rate limit, binds `127.0.0.1` (put a TLS reverse proxy in front).

## Run
```
GLANCES_BASE_URL=http://127.0.0.1:61208 [GLANCES_USERNAME=... GLANCES_PASSWORD=...] [GLANCES_HIDDEN_PROCESSES=payroll,user:finance] [GLANCES_HIDDEN_MOUNTS=/secret] SERVIO_PUBLIC_URL=https://your-host/sidecars/glances-ai-connect SERVIO_USERS_FILE=users.json node src/index.js
```
Start Glances with `glances -w` (REST API on 127.0.0.1:61208); to protect it set `[outputs] username` and `password` (a hash from `glances --set-password`). Listens on `127.0.0.1:3244`. `npm test` runs the unit tests against a fake Glances.
