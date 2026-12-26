#!/usr/bin/env node
/**
 * n8n-doctor — Unified zero-dependency CLI & read-only MCP Server for self-hosted n8n reliability.
 * License: MIT (https://kiribyte.com)
 */
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  auditN8nHost,
  auditSqlite,
  buildCustomerReport,
  normalizeBundle,
  checkHeartbeats,
  diagnoseCanary,
  findZombies,
  probeEndpoint,
  probeTargets,
  startMcpStdioServer,
  syncWorkflows,
} from '../src/index.mjs';

const VERSION = '1.0.0';

function printHelp() {
  process.stdout.write(`n8n-doctor v${VERSION}
Zero-dependency Node.js 20+ reliability auditor, watchdog, semantic Git sync, and read-only MCP server for self-hosted n8n.

Usage:
  n8n-doctor <command> [options]

Commands:
  doctor         Audit .env, docker-compose.yml & host disk for 12 production landmines
  probe          HTTP & JSON readiness probe (catches reverse-proxy 200 HTML false positives)
  zombies        Detect stuck "running" zombie executions & workflow error storms via n8n API
  canary         Compare public edge URL vs local loopback URL (pinpoints Cloudflare/proxy vs n8n)
  sqlite-audit   Read-only SQLite WAL backup-risk audit, bloat check & encryption key fingerprint
  git-sync       Canonical semantic workflow export/diff with mandatory hardcoded-secret leak blocker
  heartbeat      Silent "green" failure & cron-stall SLA watchdog via n8n API
  report         One customer diagnosis from the offline checks, with secrets removed
  mcp            Start zero-dependency read-only MCP server over stdio (for Claude/Cursor/IDEs)

Common Options:
  --pretty       Print concise human-readable report instead of JSON
  -v, --version  Show version
  -h, --help     Show help

Examples:
  n8n-doctor doctor --env ./.env --compose ./docker-compose.yml --data-dir /var/lib/n8n --pretty
  n8n-doctor probe --url http://127.0.0.1:5678/healthz --expect-json status=ok
  n8n-doctor zombies --base-url http://127.0.0.1:5678 --max-age-minutes 30
  n8n-doctor canary --public-url https://n8n.example.com/webhook/ping --local-url http://127.0.0.1:5678/webhook/ping --expect-json status=ok
  n8n-doctor sqlite-audit --data-dir /var/lib/n8n --pretty
  n8n-doctor git-sync --base-url http://127.0.0.1:5678 --out-dir ./workflows-backup
  n8n-doctor heartbeat --base-url http://127.0.0.1:5678 --config ./examples/heartbeat.example.json --pretty
  n8n-doctor report --env ./.env --compose ./docker-compose.yml --data-dir /var/lib/n8n --pretty
  n8n-doctor mcp

Exit codes: 0 = this command passed · 1 = this command found a problem · 2 = invalid usage. report exits 0 only when productionReady is true.
Full self-hosted blueprints, atomic GPG backup drills & audits: https://kiribyte.com
`);
}

function parseFlags(argv) {
  const flags = { _: [], headers: {}, urls: [] };
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === '-h' || arg === '--help') flags.help = true;
    else if (arg === '-v' || arg === '--version') flags.version = true;
    else if (arg === '--pretty') flags.pretty = true;
    else if (arg === '--dry-run') flags.dryRun = true;
    else if (arg === '--skip-integrity') flags.skipIntegrity = true;
    else if (arg === '--url') {
      if (i + 1 >= argv.length) throw new Error('MISSING_VALUE: --url requires a value');
      flags.urls.push(argv[++i]);
    } else if (arg === '--header') {
      if (i + 1 >= argv.length) throw new Error('MISSING_VALUE: --header requires "Key: Value"');
      const raw = argv[++i];
      const idx = raw.indexOf(':');
      if (idx <= 0) throw new Error(`INVALID_HEADER: Expected "Key: Value", got "${raw}"`);
      flags.headers[raw.slice(0, idx).trim()] = raw.slice(idx + 1).trim();
    } else if (arg.startsWith('--')) {
      const key = arg.slice(2);
      if (i + 1 >= argv.length) throw new Error(`MISSING_VALUE: ${arg} requires a value`);
      flags[key] = argv[++i];
    } else {
      flags._.push(arg);
    }
  }
  return flags;
}

function formatPretty(cmd, report) {
  const lines = [];
  if (cmd === 'doctor') {
    lines.push(`n8n-doctor audit | score=${report.score}/100 | critical=${report.criticalCount} warn=${report.warnCount} ok=${report.okCount}`);
    for (const f of report.findings) {
      lines.push(`  [${f.severity.padEnd(8)}] ${f.id}: ${f.title}`);
      if (f.fix) lines.push(`             Fix: ${f.fix}`);
    }
  } else if (cmd === 'probe') {
    const rows = Array.isArray(report.results) ? report.results : [report];
    for (const r of rows) {
      lines.push(`[${r.ok ? 'OK  ' : 'FAIL'}] ${r.status ?? 'ERR'} ${String(r.latencyMs ?? '-').padStart(5)}ms ${r.name} (${r.ok ? `attempts=${r.attempts.length}` : r.error})`);
    }
  } else if (cmd === 'zombies') {
    lines.push(`n8n-doctor zombies | ok=${report.ok} | zombies=${report.zombieCount} | errorStorms=${report.errorStormCount}`);
    for (const z of report.zombies) lines.push(`  [ZOMBIE] exec=${z.executionId} wf=${z.workflowId} age=${z.ageMinutes}m`);
    for (const s of report.errorStorms) lines.push(`  [STORM ] wf=${s.workflowId} errors=${s.errorCount} latest=${s.latestErrorAt}`);
  } else if (cmd === 'canary') {
    lines.push(`n8n-doctor canary | diagnosis=${report.diagnosis}`);
    lines.push(`  Public: ok=${report.publicProbe.ok} status=${report.publicProbe.status ?? 'ERR'} (${report.publicProbe.error || 'ok'})`);
    lines.push(`  Local : ok=${report.localProbe.ok} status=${report.localProbe.status ?? 'ERR'} (${report.localProbe.error || 'ok'})`);
    lines.push(`  Why   : ${report.explanation}`);
    lines.push(`  Action: ${report.recommendedAction}`);
  } else if (cmd === 'sqlite-audit') {
    lines.push(`n8n-doctor sqlite-audit | ok=${report.ok} | walActive=${report.walActive} | db=${report.sizes.dbMb}MB wal=${report.sizes.walMb}MB`);
    if (report.encryptionKeyFingerprints.dataDirConfig) {
      lines.push(`  EncryptionKey fingerprint (data-dir): ${report.encryptionKeyFingerprints.dataDirConfig}`);
    }
    for (const f of report.findings) {
      lines.push(`  [${f.severity.padEnd(8)}] ${f.id}: ${f.message}`);
      if (f.fix) lines.push(`             Fix: ${f.fix}`);
    }
  } else if (cmd === 'git-sync') {
    if (report.blockedBySecretScan) {
      lines.push(`n8n-doctor git-sync | BLOCKED BY SECRET SCAN (${report.leakCount} leak(s))`);
      for (const l of report.leaks) lines.push(`  [LEAK] ${l.workflowName} -> ${l.fieldPath} (${l.rule})`);
    } else {
      lines.push(`n8n-doctor git-sync | total=${report.totalWorkflows} created=${report.summary.created} edited=${report.summary.edited} deleted=${report.summary.deleted} unchanged=${report.summary.unchanged}`);
    }
  } else if (cmd === 'report') {
    lines.push(`n8n-doctor report | checksOk=${report.ok} | productionReady=${report.productionReady} | critical=${report.summary.critical} warn=${report.summary.warning} | checks=${report.summary.checksRun} skipped=${report.summary.checksSkipped}`);
    if (!report.productionReady) lines.push('  Partial result. Skipped checks are not a pass, and this is not a whole-environment health verdict.');
    for (const item of report.nextActions) {
      lines.push(`  [${item.severity.padEnd(8)}] ${item.source}/${item.id}: ${item.title}`);
      if (item.action) lines.push(`             Next: ${item.action}`);
    }
    if (report.error) lines.push(`  ${report.error}`);
  } else if (cmd === 'heartbeat') {
    lines.push(`n8n-doctor heartbeat | ok=${report.ok} | healthy=${report.healthy}/${report.total}`);
    for (const r of report.results) {
      lines.push(`  [${r.ok ? 'OK  ' : 'FAIL'}] ${r.name} (id=${r.workflowId}) age=${r.ageMinutes ?? '-'}m / max=${r.maxSilenceMinutes}m (${r.reason})`);
    }
  } else {
    return JSON.stringify(report, null, 2) + '\n';
  }
  return lines.join('\n') + '\n';
}

export async function runCli(argv = process.argv.slice(2)) {
  if (argv.length === 0 || argv[0] === '-h' || argv[0] === '--help') {
    printHelp();
    return 0;
  }
  if (argv[0] === '-v' || argv[0] === '--version') {
    process.stdout.write(`${VERSION}\n`);
    return 0;
  }

  const cmd = argv[0];
  const flags = parseFlags(argv.slice(1));
  if (flags.help) {
    printHelp();
    return 0;
  }

  if (cmd === 'mcp') {
    startMcpStdioServer();
    return null; // Long-running stdio server
  }

  let report;
  switch (cmd) {
    case 'doctor':
      report = auditN8nHost({
        envPath: flags.env || null,
        composePath: flags.compose || null,
        dataDir: flags['data-dir'] || null,
        minFreeGb: flags['min-free-gb'] ? Number(flags['min-free-gb']) : 2,
      });
      break;

    case 'probe': {
      const defaults = {
        method: flags.method || 'GET',
        headers: flags.headers,
        timeoutMs: flags['timeout-ms'] ? Number(flags['timeout-ms']) : 4000,
        retries: flags.retries !== undefined ? Number(flags.retries) : 2,
        retryDelayMs: flags['retry-delay-ms'] ? Number(flags['retry-delay-ms']) : 300,
        expectedStatus: flags['expect-status'] || '200-299',
        expectJson: flags['expect-json'] || null,
      };
      if (flags.config) {
        const cfg = JSON.parse(fs.readFileSync(path.resolve(flags.config), 'utf8'));
        const targets = Array.isArray(cfg) ? cfg : cfg.targets;
        report = await probeTargets(targets, { ...defaults, ...(cfg.defaults || {}) }, Number(flags.concurrency || 4));
      } else if (flags.urls.length === 1) {
        report = await probeEndpoint({ ...defaults, url: flags.urls[0] });
      } else if (flags.urls.length > 1) {
        report = await probeTargets(flags.urls, defaults, Number(flags.concurrency || 4));
      } else {
        throw new Error('NO_TARGETS: probe requires --url or --config');
      }
      break;
    }

    case 'zombies':
      report = await findZombies({
        baseUrl: flags['base-url'] || process.env.N8N_BASE_URL,
        apiKey: flags['api-key'] || process.env.N8N_API_KEY,
        maxAgeMinutes: flags['max-age-minutes'] ? Number(flags['max-age-minutes']) : 30,
        errorWindowMinutes: flags['error-window-minutes'] ? Number(flags['error-window-minutes']) : 60,
        maxRecentErrors: flags['max-recent-errors'] ? Number(flags['max-recent-errors']) : 5,
      });
      break;

    case 'canary':
      report = await diagnoseCanary({
        publicUrl: flags['public-url'],
        localUrl: flags['local-url'],
        healthzUrl: flags['healthz-url'] || null,
        headers: flags.headers,
        expectJson: flags['expect-json'] || null,
        timeoutMs: flags['timeout-ms'] ? Number(flags['timeout-ms']) : 5000,
      });
      break;

    case 'sqlite-audit':
      report = auditSqlite({
        dataDir: flags['data-dir'] || null,
        dbPath: flags.db || null,
        envEncryptionKey: process.env.N8N_ENCRYPTION_KEY || null,
        runIntegrityCheck: !flags.skipIntegrity,
      });
      break;

    case 'git-sync':
      report = await syncWorkflows({
        baseUrl: flags['base-url'] || process.env.N8N_BASE_URL || null,
        apiKey: flags['api-key'] || process.env.N8N_API_KEY || null,
        inputDir: flags['input-dir'] || null,
        outDir: flags['out-dir'],
        dryRun: Boolean(flags.dryRun),
      });
      break;

    case 'report': {
      let bundle = {};
      if (flags.bundle) bundle = normalizeBundle(JSON.parse(fs.readFileSync(path.resolve(flags.bundle), 'utf8').replace(/^\uFEFF/, '')));
      const doctor = auditN8nHost({
        envPath: flags.env || null,
        composePath: flags.compose || null,
        dataDir: flags['data-dir'] || null,
        minFreeGb: flags['min-free-gb'] ? Number(flags['min-free-gb']) : 2,
      });
      const sqlite = flags['data-dir'] || flags.db
        ? auditSqlite({
          dataDir: flags['data-dir'] || null,
          dbPath: flags.db || null,
          envEncryptionKey: process.env.N8N_ENCRYPTION_KEY || null,
          runIntegrityCheck: !flags.skipIntegrity,
        })
        : null;
      report = buildCustomerReport({
        ...bundle,
        doctor,
        sqlite: sqlite || bundle.sqlite || null,
      });
      break;
    }

    case 'heartbeat': {
      if (!flags.config) throw new Error('MISSING_CONFIG: heartbeat requires --config <workflows.json>');
      const cfg = JSON.parse(fs.readFileSync(path.resolve(flags.config), 'utf8'));
      const workflows = Array.isArray(cfg) ? cfg : cfg.workflows;
      report = await checkHeartbeats({
        baseUrl: flags['base-url'] || cfg.baseUrl || process.env.N8N_BASE_URL,
        apiKey: flags['api-key'] || process.env.N8N_API_KEY,
        workflows,
      });
      break;
    }

    default:
      throw new Error(`UNKNOWN_COMMAND: ${cmd} (run "n8n-doctor --help" for commands)`);
  }

  process.stdout.write(flags.pretty ? formatPretty(cmd, report) : JSON.stringify(report, null, 2) + '\n');
  if (report && typeof report.productionReady === 'boolean') return report.productionReady ? 0 : 1;
  if (report && typeof report.ok === 'boolean') return report.ok ? 0 : 1;
  return 1;
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  runCli()
    .then((code) => {
      if (typeof code === 'number') process.exitCode = code;
    })
    .catch((err) => {
      process.stderr.write(`${err.message}\n`);
      process.exitCode = 2;
    });
}
