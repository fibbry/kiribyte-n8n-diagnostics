/**
 * n8n-doctor — Static & Host Configuration Landmine Auditor (Item #1).
 * Scans .env, docker-compose.yml, and host disk headroom without ever printing raw secret values.
 * License: MIT (https://kiribyte.com)
 */
import fs from 'node:fs';
import path from 'node:path';

export function parseEnvText(text = '') {
  const vars = {};
  for (const rawLine of String(text).split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line || line.startsWith('#')) continue;
    const cleaned = line.startsWith('export ') ? line.slice(7).trim() : line;
    const eq = cleaned.indexOf('=');
    if (eq <= 0) continue;
    const key = cleaned.slice(0, eq).trim();
    let val = cleaned.slice(eq + 1).trim();
    if ((val.startsWith('"') && val.endsWith('"')) || (val.startsWith("'") && val.endsWith("'"))) {
      val = val.slice(1, -1);
    } else {
      const hashIdx = val.indexOf(' #');
      if (hashIdx >= 0) val = val.slice(0, hashIdx).trim();
    }
    vars[key] = val;
  }
  return vars;
}

export function inspectComposeText(text = '') {
  const content = String(text);
  const envVars = {};

  // Extract KEY=VALUE or KEY: VALUE environment entries cleanly without external YAML deps
  for (const line of content.split(/\r?\n/)) {
    const listMatch = /^\s*-\s*([A-Z][A-Z0-9_]+)\s*=\s*(.+?)\s*$/.exec(line);
    if (listMatch) {
      envVars[listMatch[1]] = listMatch[2].replace(/^['"]|['"]$/g, '');
      continue;
    }
    const mapMatch = /^\s+([A-Z][A-Z0-9_]+)\s*:\s*(.+?)\s*$/.exec(line);
    if (mapMatch && !/^(image|restart|ports|volumes|command|container_name|networks|depends_on)$/i.test(mapMatch[1])) {
      envVars[mapMatch[1]] = mapMatch[2].replace(/^['"]|['"]$/g, '');
    }
  }

  const imageMatch = /^\s*image:\s*([^\s#]+)/m.exec(content);
  const image = imageMatch ? imageMatch[1].replace(/^['"]|['"]$/g, '') : null;
  const restartMatch = /^\s*restart:\s*([^\s#]+)/m.exec(content);
  const restart = restartMatch ? restartMatch[1].replace(/^['"]|['"]$/g, '') : null;
  const hasHealthcheck = /^\s*healthcheck:\s*$/m.test(content);
  const hasMemoryLimit = /^\s*(mem_limit|memory):\s*\S+/m.test(content);

  // Detect exposed host port 5678 without 127.0.0.1 loopback binding
  const exposedPublicPort = /^\s*-\s*['"]?(?:0\.0\.0\.0:)?5678:5678['"]?/m.test(content);
  const boundLoopbackPort = /^\s*-\s*['"]?127\.0\.0\.1:5678:5678['"]?/m.test(content);
  const envFileDeclared = /^\s*env_file:\s*(\S+|$)/m.test(content);

  return {
    image,
    restart,
    hasHealthcheck,
    hasMemoryLimit,
    exposedPublicPort,
    boundLoopbackPort,
    envFileDeclared,
    envVars,
  };
}

export function auditN8nHost({
  envPath = null,
  composePath = null,
  dataDir = null,
  envOverrides = {},
  minFreeGb = 2,
  minFreePercent = 10,
} = {}) {
  const findings = [];
  const add = (id, severity, title, detail, fix) => {
    findings.push({ id, severity, title, detail, fix });
  };

  let envFileVars = {};
  let composeInfo = null;
  const sourcesChecked = [];

  if (envPath) {
    const resolved = path.resolve(envPath);
    if (!fs.existsSync(resolved)) {
      throw new Error(`ENV_FILE_NOT_FOUND: ${resolved}`);
    }
    envFileVars = parseEnvText(fs.readFileSync(resolved, 'utf8'));
    sourcesChecked.push(`env:${path.basename(resolved)}`);
  }

  if (composePath) {
    const resolved = path.resolve(composePath);
    if (!fs.existsSync(resolved)) {
      throw new Error(`COMPOSE_FILE_NOT_FOUND: ${resolved}`);
    }
    composeInfo = inspectComposeText(fs.readFileSync(resolved, 'utf8'));
    sourcesChecked.push(`compose:${path.basename(resolved)}`);
  }

  // Merge effective non-secret env keys (compose < .env < explicit overrides)
  const effectiveEnv = {
    ...(composeInfo?.envVars || {}),
    ...envFileVars,
    ...(envOverrides || {}),
  };

  const hasVal = (k) => {
    const v = effectiveEnv[k];
    return typeof v === 'string' && v.trim().length > 0 && !/^\$\{[^}]+\}$/.test(v.trim());
  };
  const isVarRef = (k) => typeof effectiveEnv[k] === 'string' && /^\$\{[^}]+\}$/.test(effectiveEnv[k].trim());
  const envFileUnread = Boolean(composeInfo?.envFileDeclared) && !envPath;
  if (envFileUnread) {
    add(
      'ENV_FILE_UNREAD',
      'WARN',
      'Compose references an env file this run did not read',
      'Keys that appear only in that file are unconfirmed. They are not evidence that the running instance lacks them.',
      'Pass the env file with --env, or treat this report as a partial file review.'
    );
  }

  // 1. Execution data pruning (prevents SQLite/Postgres disk bloat & SQLITE_FULL)
  const pruneRaw = effectiveEnv.EXECUTIONS_DATA_PRUNE;
  const pruneExplicit = typeof pruneRaw === 'string' && pruneRaw.trim() !== '';
  if (envFileUnread && !pruneExplicit) {
    add('PRUNE_UNCONFIRMED', 'INFO', 'Execution pruning was not visible in the files read', 'The unread env file may set EXECUTIONS_DATA_PRUNE. If it does not, current n8n defaults to pruning on, with a 336 hour age and a 10000 execution cap.', 'Read the env file before calling pruning disabled.');
  } else if (!pruneExplicit) {
    add(
      'PRUNE_USING_DEFAULT',
      'INFO',
      'Execution pruning is not overridden',
      'EXECUTIONS_DATA_PRUNE is unset. Current n8n documentation defaults it to true, EXECUTIONS_DATA_MAX_AGE to 336 hours, and EXECUTIONS_DATA_PRUNE_MAX_COUNT to 10000. Unset is not the same as off.',
      'Set an explicit value only if this instance should differ from the documented default.'
    );
  } else if (String(pruneRaw).toLowerCase() !== 'true') {
    add(
      'PRUNE_DISABLED',
      'CRITICAL',
      'Execution history pruning is explicitly disabled',
      'EXECUTIONS_DATA_PRUNE is set to a value other than true. Finished executions will remain until something else deletes them.',
      'Set EXECUTIONS_DATA_PRUNE=true. The documented age default is 336 hours; set EXECUTIONS_DATA_MAX_AGE only to override it.'
    );
  } else {
    const maxAgeRaw = effectiveEnv.EXECUTIONS_DATA_MAX_AGE;
    const maxAgeExplicit = typeof maxAgeRaw === 'string' && maxAgeRaw.trim() !== '';
    const maxAge = Number(maxAgeRaw);
    if (!maxAgeExplicit) {
      add(
        'PRUNE_MAX_AGE_DEFAULT',
        'INFO',
        'Execution age limit is not overridden',
        'EXECUTIONS_DATA_MAX_AGE is unset. The documented default is 336 hours.',
        'Set a lower value only when this instance should keep less history than the default.'
      );
    } else if (!Number.isFinite(maxAge) || maxAge <= 0) {
      add(
        'PRUNE_MAX_AGE_UNSET',
        'WARN',
        'EXECUTIONS_DATA_MAX_AGE is not a positive number',
        'Pruning is enabled, but the age limit is not usable.',
        'Set EXECUTIONS_DATA_MAX_AGE=336, or a lower hour count for a high-volume instance.'
      );
    } else if (maxAge > 336) {
      add(
        'PRUNE_MAX_AGE_HIGH',
        'WARN',
        `EXECUTIONS_DATA_MAX_AGE is high (${maxAge}h)`,
        'Retaining more than 14 days of raw execution payloads can bloat SQLite/Postgres rapidly.',
        'Consider lowering EXECUTIONS_DATA_MAX_AGE to 72-168 hours and setting EXECUTIONS_DATA_SAVE_ON_SUCCESS=none for high-frequency flows.'
      );
    } else {
      add('PRUNE_OK', 'OK', 'Execution history pruning is configured', `EXECUTIONS_DATA_PRUNE=true, MAX_AGE=${maxAge}h.`, null);
    }
  }

  // 2. Explicit WEBHOOK_URL / N8N_WEBHOOK_URL pinning
  if (!hasVal('WEBHOOK_URL') && !hasVal('N8N_WEBHOOK_URL')) {
    add(
      'WEBHOOK_URL_UNPINNED',
      'CRITICAL',
      'Public WEBHOOK_URL is not pinned',
      'Without an explicit WEBHOOK_URL, container restarts or proxy changes can alter generated webhook paths and silently break external integrations.',
      'Set WEBHOOK_URL=https://n8n.yourdomain.com/ in your environment.'
    );
  } else {
    add('WEBHOOK_URL_OK', 'OK', 'Public WEBHOOK_URL is pinned', 'Explicit webhook URL is present in config.', null);
  }

  // 3. Explicit N8N_ENCRYPTION_KEY (never print its value!)
  if (envFileUnread && !hasVal('N8N_ENCRYPTION_KEY') && !isVarRef('N8N_ENCRYPTION_KEY')) {
    add('ENCRYPTION_KEY_UNCONFIRMED', 'INFO', 'N8N_ENCRYPTION_KEY was not visible in the files read', 'The unread env file may set it. This is not proof the running instance auto-generated a key.', 'Read the env file before calling the key unmanaged. Do not print the value.');
  } else if (!hasVal('N8N_ENCRYPTION_KEY') && !isVarRef('N8N_ENCRYPTION_KEY')) {
    add(
      'ENCRYPTION_KEY_IMPLICIT',
      'CRITICAL',
      'N8N_ENCRYPTION_KEY is not explicitly managed in env/compose',
      'If n8n auto-generates a key inside the container volume and you lose it, restored databases boot with HTTP 200 but silently fail to decrypt every credential.',
      'Generate a strong random N8N_ENCRYPTION_KEY, inject it via env/secrets, and store an offline copy in your password manager.'
    );
  } else {
    add(
      'ENCRYPTION_KEY_PRESENT',
      'OK',
      'N8N_ENCRYPTION_KEY is explicitly configured',
      'Key value is redacted by n8n-doctor; verify you also keep an offline backup copy.',
      null
    );
  }

  // 4. Queue mode Redis & healthcheck consistency (Issue #37581)
  if (String(effectiveEnv.EXECUTIONS_MODE || '').toLowerCase() === 'queue') {
    if (String(effectiveEnv.QUEUE_HEALTH_CHECK_ACTIVE || '').toLowerCase() !== 'true') {
      add(
        'QUEUE_HEALTH_CHECK_OFF',
        'CRITICAL',
        'Queue mode active without QUEUE_HEALTH_CHECK_ACTIVE=true',
        'In queue mode, workers can stall after Redis/network drops while /healthz still returns 200 unless readiness health checks are enabled.',
        'Set QUEUE_HEALTH_CHECK_ACTIVE=true and probe /healthz/readiness.'
      );
    }
    if (!hasVal('QUEUE_BULL_REDIS_HOST') && !isVarRef('QUEUE_BULL_REDIS_HOST')) {
      add(
        'QUEUE_REDIS_HOST_MISSING',
        'CRITICAL',
        'Queue mode active without QUEUE_BULL_REDIS_HOST',
        'Queue mode requires an explicit Redis backend host.',
        'Set QUEUE_BULL_REDIS_HOST and verify Redis persistence/reconnection policy.'
      );
    }
  }

  // 5. Docker Compose hardening checks
  if (composeInfo) {
    if (!composeInfo.image) {
      add('IMAGE_MISSING', 'WARN', 'Could not detect n8n Docker image tag in compose file', 'Verify image pinning manually.', 'Pin an explicit version tag such as docker.n8n.io/n8nio/n8n:1.x.y.');
    } else if (/:latest$/i.test(composeInfo.image) || !composeInfo.image.includes(':')) {
      add(
        'IMAGE_UNPINNED',
        'WARN',
        `Docker image is not pinned (${composeInfo.image})`,
        'Using :latest risks silent breaking node changes during container recreation.',
        'Pin an explicit tested version tag (e.g. docker.n8n.io/n8nio/n8n:1.95.3) and test upgrades against a backup first.'
      );
    } else {
      add('IMAGE_PINNED', 'OK', 'Docker image tag is explicitly pinned', `Image: ${composeInfo.image}`, null);
    }

    if (!composeInfo.restart || !/^(unless-stopped|always)$/i.test(composeInfo.restart)) {
      add(
        'RESTART_POLICY_WEAK',
        'WARN',
        `Docker restart policy is missing or weak (${composeInfo.restart || 'none'})`,
        'If Node.js is OOM-killed by the Linux kernel, n8n will stay down until manual intervention.',
        'Add restart: unless-stopped to your n8n service.'
      );
    } else {
      add('RESTART_POLICY_OK', 'OK', 'Docker restart policy is configured', `restart: ${composeInfo.restart}`, null);
    }

    if (!composeInfo.hasHealthcheck) {
      add(
        'HEALTHCHECK_MISSING',
        'WARN',
        'No Docker healthcheck defined in compose file',
        'Docker only checks if PID 1 exists; hung event loops or broken proxies go undetected.',
        'Add a healthcheck calling n8n-doctor probe --url http://127.0.0.1:5678/healthz --expect-json status=ok.'
      );
    } else {
      add('HEALTHCHECK_PRESENT', 'OK', 'Docker healthcheck block is present', 'Verify it asserts JSON status=ok rather than plain HTTP 200.', null);
    }

    if (!composeInfo.hasMemoryLimit && !String(effectiveEnv.NODE_OPTIONS || '').includes('max-old-space-size')) {
      add(
        'MEMORY_GUARD_MISSING',
        'WARN',
        'No container memory limit or NODE_OPTIONS heap cap detected',
        'Large JSON/AI payloads can trigger unbounded heap growth and silent kernel OOM kills.',
        'Set mem_limit (or deploy.resources.limits.memory) and NODE_OPTIONS=--max-old-space-size=2048.'
      );
    } else {
      add('MEMORY_GUARD_OK', 'OK', 'Memory limit or Node heap cap is configured', 'Helps bound OOM blast radius.', null);
    }

    if (composeInfo.exposedPublicPort && !composeInfo.boundLoopbackPort) {
      add(
        'PORT_EXPOSED_PUBLICLY',
        'WARN',
        'Port 5678 appears bound on all interfaces (0.0.0.0:5678)',
        'Binding 5678 publicly can bypass reverse-proxy TLS/WAF rules if host firewall is misconfigured.',
        'Bind loopback-only ports: - "127.0.0.1:5678:5678" and terminate TLS in Nginx/Caddy/Traefik.'
      );
    }
  }

  // 6. SQLite vacuum & payload storage hints when not using Postgres
  const dbType = String(effectiveEnv.DB_TYPE || 'sqlite').toLowerCase();
  if (dbType === 'sqlite' && envFileUnread && String(effectiveEnv.DB_SQLITE_VACUUM_ON_STARTUP || '').toLowerCase() !== 'true') {
    add('SQLITE_VACUUM_UNCONFIRMED', 'INFO', 'SQLite vacuum setting was not visible in the files read', 'The unread env file may enable DB_SQLITE_VACUUM_ON_STARTUP.', 'Read the env file before treating vacuum as off.');
  } else if (dbType === 'sqlite' && String(effectiveEnv.DB_SQLITE_VACUUM_ON_STARTUP || '').toLowerCase() !== 'true') {
    const vacuumExplicit = typeof effectiveEnv.DB_SQLITE_VACUUM_ON_STARTUP === 'string' && effectiveEnv.DB_SQLITE_VACUUM_ON_STARTUP.trim() !== '';
    add(
      vacuumExplicit ? 'SQLITE_VACUUM_OFF' : 'SQLITE_VACUUM_DEFAULT',
      'INFO',
      'SQLite startup vacuum is not enabled',
      vacuumExplicit
        ? 'DB_SQLITE_VACUUM_ON_STARTUP is explicitly not true. Pruned rows stay allocated until a vacuum.'
        : 'DB_SQLITE_VACUUM_ON_STARTUP is unset. The documented default does not vacuum on startup, so pruning does not return disk space by itself.',
      'Set DB_SQLITE_VACUUM_ON_STARTUP=true only during a planned restart. It can add startup time on a large database.'
    );
  }

  // 7. Host disk free space check via native Node 20+ fs.statfsSync
  if (dataDir) {
    const resolvedDir = path.resolve(dataDir);
    if (!fs.existsSync(resolvedDir)) {
      add('DATA_DIR_MISSING', 'CRITICAL', `Data directory does not exist: ${resolvedDir}`, 'Cannot verify disk headroom or database files.', 'Pass the real mounted n8n data directory via --data-dir.');
    } else {
      sourcesChecked.push(`disk:${resolvedDir}`);
      if (typeof fs.statfsSync === 'function') {
        const stats = fs.statfsSync(resolvedDir);
        const totalBytes = Number(stats.blocks) * Number(stats.bsize);
        const freeBytes = Number(stats.bavail) * Number(stats.bsize);
        const freeGb = Number((freeBytes / 1024 ** 3).toFixed(2));
        const freePct = totalBytes > 0 ? Number(((freeBytes / totalBytes) * 100).toFixed(1)) : 0;

        if (freeGb < minFreeGb || freePct < minFreePercent) {
          add(
            'DISK_SPACE_CRITICAL',
            'CRITICAL',
            `Low host disk space (${freeGb} GB / ${freePct}% free)`,
            'Running out of disk space triggers SQLITE_FULL and halts all workflows and saves immediately.',
            'Prune execution history, clear old Docker images/logs, or expand the host volume immediately.'
          );
        } else {
          add('DISK_SPACE_OK', 'OK', `Host disk headroom healthy (${freeGb} GB / ${freePct}% free)`, `Checked volume hosting ${resolvedDir}.`, null);
        }
      }
    }
  }

  const criticalCount = findings.filter((f) => f.severity === 'CRITICAL').length;
  const warnCount = findings.filter((f) => f.severity === 'WARN').length;
  const okCount = findings.filter((f) => f.severity === 'OK').length;
  const score = Math.max(0, 100 - criticalCount * 22 - warnCount * 8);

  return {
    ok: criticalCount === 0,
    score,
    criticalCount,
    warnCount,
    okCount,
    sourcesChecked,
    checkedAt: new Date().toISOString(),
    findings,
  };
}
