# n8n-doctor

**Zero-dependency Node.js 20+ reliability doctor, zombie execution hunter, Cloudflare/reverse-proxy blame pinpointer, SQLite WAL auditor, free semantic Git workflow sync, silent-failure watchdog, and read-only MCP server for self-hosted n8n.**

> **Why `Uptime Kuma` and `/healthz` aren't enough for self-hosted n8n:**
> Real self-hosted n8n outages rarely crash port `5678`. Instead:
> - `/healthz` stays `200 OK` while stuck **zombie executions** hang in `running` for hours after an OOM or sub-workflow deadlock (`n8n-io/n8n` #38396, #33484, #37581).
> - Cloudflare Bot Fight Mode or a reverse proxy returns `403` / `200 OK` HTML while your local n8n logs stay completely empty.
> - Raw `tar` / `cp` backup scripts exit `0` on a live **SQLite WAL** database and silently produce corrupted restores (`SQLITE_CORRUPT`) — or boot cleanly with a mismatched `N8N_ENCRYPTION_KEY` that silently breaks every credential.
> - Cron workflows stop firing with **zero errors**, and Git version control is locked behind Enterprise plans.
>
> **`n8n-doctor`** catches all of them in a single **0-dependency** Node.js 20+ CLI that runs directly on your VPS, inside the official `n8nio/n8n` container, or as a **read-only MCP server** inside Claude Code / Cursor / Antigravity / OpenCode.

## Capabilities (All 100% Free & MIT Licensed)

| Command | Problem It Solves | Zero-Dep Highlights |
|---|---|---|
| **`doctor`** | Silent self-hosted config landmines (`SQLITE_FULL`, unpinned `WEBHOOK_URL`, implicit `N8N_ENCRYPTION_KEY`, `:latest` tags, missing memory cap, public `:5678` exposure) | Audits `.env`, `docker-compose.yml`, and host disk headroom (`fs.statfsSync`) — **never prints raw secret values** |
| **`zombies`** | Executions stuck in `running` for hours or sudden workflow error storms while `/healthz` stays green | Queries read-only `/api/v1/executions` with configurable `--max-age-minutes` & `--max-recent-errors`. Results are diagnostic clues from the API the key can see, not proof that every stuck run is visible |
| **`canary`** | "Is n8n down, did webhooks silently unregister, or did Cloudflare/Nginx block it?" | Compares `--public-url` vs `--local-url` (+ `/healthz`) in parallel and returns a root-cause clue. Confirm with host logs before changing production |
| **`sqlite-audit`** | Silent SQLite WAL backup corruption, runaway `-wal` bloat, and `N8N_ENCRYPTION_KEY` mismatch traps | Reads raw SQLite format-3 header bytes and can detect WAL mode without `sqlite3`. Read-only `PRAGMA quick_check` runs only when the host `sqlite3` CLI is installed. Key comparison uses non-reversible SHA-256 fingerprints |
| **`git-sync`** | Git versioning locked behind paywall + noisy timestamp diffs + accidental API key leaks in workflow JSON | Canonical key-sorted JSON snapshots, semantic Created/Edited/Deleted diff, and a **mandatory hardcoded-secret leak blocker**. The blocker is regex-based and can miss unusual encodings or split secrets |
| **`heartbeat`** | Silent "green" failures & cron triggers stopping for days with no Error Trigger firing | Verifies critical workflows actually recorded a `status=success` run within `maxSilenceMinutes` — no paid SaaS needed |
| **`probe`** | Reverse proxies returning `200 OK` HTML login/error pages instead of `{"status":"ok"}` | `--expect-json status=ok`, `AbortController` timeouts, linear-backoff retries, sensitive header auto-redaction |
| **`report`** | A customer needs one page, not six command outputs | Reuses `doctor` and `sqlite-audit`. Saved `probe`, `canary`, `heartbeat`, and `zombies` JSON can be passed with `--bundle`, including a raw probe result file. `ok` covers only the checks that ran. `productionReady` is true only when every check ran and passed. Secret-shaped text is removed. |
| **`mcp`** | Let AI coding assistants diagnose production n8n without write access | Zero-dependency read-only JSON-RPC 2.0 **MCP Server over `stdio`** exposing 6 read-only audit tools. The operator chooses `N8N_BASE_URL` and a read-only API key. The process inherits the host user's file permissions and does not sandbox the filesystem |

## Use the official tool first

This CLI does not reimplement n8n. Use the official feature when it already answers the question.

| Need | Use this | What this CLI still checks |
|---|---|---|
| Is the process up, and is the database ready? | [`/healthz` and `/healthz/readiness`](https://docs.n8n.io/deploy/host-n8n/keep-n8n-running/monitor-n8n) | `probe` only flags HTTP 200 whose body is HTML instead of the expected JSON |
| Execution history growth | [Pruning is on by default](https://docs.n8n.io/deploy/host-n8n/configure-n8n/scaling/manage-execution-data) (336 hours, 10,000 executions). Unset is not off | `doctor` says when a value is unset, explicit, or not visible in the files it read |
| A restorable backup | [Stop n8n and copy `.n8n`, or take a consistent SQLite snapshot](https://docs.n8n.io/deploy/host-n8n/keep-n8n-running/backup-and-restore). `n8n export:workflow` exports workflows; `n8n export:credentials` exports credentials. Neither replaces a consistent SQLite snapshot or a stopped-instance copy of `.n8n` | `sqlite-audit` only reports WAL mode, `PRAGMA quick_check` when `sqlite3` is available, and encryption-key fingerprints. A raw copy of a live WAL file is not a backup |
| Stuck executions and database size | [n8n-guard](https://github.com/flow-84/n8n-guard) reads SQLite or Postgres and stays read-only | `zombies` remains for an API-only check when you do not want a second database client |
| Workflow JSON lint | [vladosskins178/n8n-doctor](https://github.com/vladosskins178/n8n-doctor) lints exported workflows | This package does not lint node graphs |
| Alerts | [Uptime Kuma](https://github.com/louislam/uptime-kuma) and n8n's Error Trigger | No alerting product is added here |

`report` only says the instance is production-ready when every check ran on live data and passed. Skipped, unread, and simulated inputs stay labeled.

## Quick Start

Requires **Node.js 20+** (no `npm install`, zero dependencies):

```bash
git clone https://github.com/fibbry/kiribyte-n8n-diagnostics.git
cd kiribyte-n8n-diagnostics

# Run the full automated test suite (HTTP, SQLite, Git-Sync, Heartbeat & MCP stdio)
npm test
```

### 1. Audit Your Self-Hosted Config & Disk Space (`doctor`)

```bash
node ./bin/n8n-doctor.mjs doctor \
  --env /srv/n8n/.env \
  --compose /srv/n8n/docker-compose.yml \
  --data-dir /srv/n8n/data \
  --pretty
```

### 2. Catch Zombie Executions & Error Storms (`zombies`)

```bash
export N8N_API_KEY="your-readonly-api-key"
node ./bin/n8n-doctor.mjs zombies \
  --base-url http://127.0.0.1:5678 \
  --max-age-minutes 30 \
  --pretty
```

### 3. Pinpoint Cloudflare / Reverse-Proxy vs n8n Failures (`canary`)

```bash
node ./bin/n8n-doctor.mjs canary \
  --public-url https://n8n.example.com/webhook/health-canary \
  --local-url http://127.0.0.1:5678/webhook/health-canary \
  --healthz-url http://127.0.0.1:5678/healthz \
  --expect-json status=ok \
  --pretty
```

### 4. Audit SQLite WAL Risk, Bloat & Encryption Key Parity (`sqlite-audit`)

```bash
node ./bin/n8n-doctor.mjs sqlite-audit --data-dir /srv/n8n/data --pretty
```

### 5. Semantic Workflow Git Snapshots With Hardcoded Secret Protection (`git-sync`)

```bash
node ./bin/n8n-doctor.mjs git-sync \
  --base-url http://127.0.0.1:5678 \
  --out-dir ./n8n-workflows-git \
  --pretty
```

If any workflow contains a hardcoded OpenAI/Stripe/GitHub/AWS/Bearer/private key literal, `git-sync` **aborts before writing** and reports the exact workflow and field path (with the secret value redacted). The scan is regex-based and can miss unusual encodings, concatenated values, or secrets stored outside the patterns it knows.

### 6. Watchdog for Silent Cron / Webhook Stalls (`heartbeat`)

```bash
node ./bin/n8n-doctor.mjs heartbeat \
  --base-url http://127.0.0.1:5678 \
  --config ./examples/heartbeat.example.json \
  --pretty
```

### 7. Connect as a Zero-Dependency Read-Only MCP Server (`mcp`)

Add to your Claude Code, Cursor, Antigravity, or OpenCode MCP configuration (see [`examples/mcp-client-config.example.json`](examples/mcp-client-config.example.json)):

```json
{
  "mcpServers": {
    "n8n-doctor": {
      "command": "node",
      "args": ["/path/to/n8n-doctor/bin/n8n-doctor.mjs", "mcp"],
      "env": {
        "N8N_BASE_URL": "http://127.0.0.1:5678",
        "N8N_API_KEY": "your-readonly-api-key"
      }
    }
  }
}
```

Then ask your AI assistant: *"Run n8n_doctor_audit and n8n_find_zombies on my self-hosted n8n and tell me if anything is silently failing."*

---

## Need Turnkey Encrypted Backups, Queue-Mode Workflows & Budget Breakers?

`n8n-doctor` is free and MIT-licensed (9 commands including report and mcp). Configurable commercial kits are listed at **[kiribyte.com](https://kiribyte.com)**:

| Capability | `n8n-doctor` (Free MIT) | [Ops & n8n Starter Pack v1.1.0 ($29)](https://kiribyte.com/starter-pack.html) | [Multi-Model Orchestrator Pro v1.1.0 ($79)](https://kiribyte.com/orchestrator-pro.html) |
|---|:---:|:---:|:---:|
| Read-only auditor, zombie hunter, canary, SQLite WAL audit, semantic git-sync, heartbeat, report & MCP server | **Included** | Compatible | Compatible |
| Configurable SQLite `.backup` / PostgreSQL GPG-encrypted backup templates and an optional restore drill with `N8N_ENCRYPTION_KEY` fingerprint check | Audit only | **Included** | **Included** |
| 5 n8n workflow templates (idempotent intake, PostgreSQL multi-worker dedupe ledger, failure alert router, DLQ replay guard, AI Agent loop & cost breaker) | — | **Included** | **Included** |
| Zero-dependency multi-model router with configurable per-run and daily estimated USD budget checks, AI loop circuit breaker & SHA-256 receipt verifier | — | — | **Included** |

These budget checks compare estimated spend against values you configure. They are not a monthly invoice hard cap. Diagnosis output from this CLI is a clue for an operator, not an automatic production change. `n8n-doctor` stays read-only: it does not write workflows, rotate keys, or open a network listener beyond the `mcp` stdio process you start.

Read a synthetic public example: **[Sample Audit Report](https://kiribyte.com/sample-audit.html)**

Want a hands-off senior review of an existing n8n or AI pipeline? See our fixed-scope asynchronous **[Workflow Audit & Hardening ($199, 5 business days, zero SSH/credential access)](https://kiribyte.com/workflow-audit.html)** (English / Japanese).

## License

MIT © 2026 [Kiribyte](https://kiribyte.com) · Support: `support@kiribyte.com`
