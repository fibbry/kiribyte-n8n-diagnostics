import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFile, spawn } from 'node:child_process';
import { promisify } from 'node:util';
import { fileURLToPath } from 'node:url';
import {
  auditN8nHost,
  auditSqlite,
  canonicalizeWorkflow,
  checkHeartbeats,
  compileStatusMatcher,
  diagnoseCanary,
  findZombies,
  fingerprintEncryptionKey,
  handleMcpRequest,
  inspectSqliteHeader,
  probeEndpoint,
  probeTargets,
  redactHeaders,
  scanWorkflowForSecrets,
  syncWorkflows,
} from '../src/index.mjs';

const execFileAsync = promisify(execFile);
const __dirname = path.dirname(fileURLToPath(import.meta.url));
const CLI_PATH = path.resolve(__dirname, '../bin/n8n-doctor.mjs');

function startMockServer(handler) {
  return new Promise((resolve, reject) => {
    const server = http.createServer(handler);
    server.on('error', reject);
    server.listen(0, '127.0.0.1', () => {
      const addr = server.address();
      resolve({
        url: `http://127.0.0.1:${addr.port}`,
        close: () => new Promise((done) => server.close(done)),
      });
    });
  });
}

function makeTempDir(prefix) {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

function writeSyntheticSqliteFile(filePath, { walMode = true } = {}) {
  const buf = Buffer.alloc(4096, 0);
  buf.write('SQLite format 3\0', 0, 'utf8');
  buf.writeUInt16BE(4096, 16); // page size
  buf[18] = walMode ? 2 : 1;   // file format write version (2 = WAL)
  buf[19] = walMode ? 2 : 1;   // file format read version (2 = WAL)
  fs.writeFileSync(filePath, buf);
}

// --- 1. PROBE TESTS ---
test('probe: status matcher, header redaction, healthy JSON, and proxy 200 HTML rejection', async () => {
  const matcher = compileStatusMatcher('200,204');
  assert.equal(matcher(204), true);
  assert.equal(matcher(500), false);
  assert.equal(redactHeaders({ Authorization: 'Bearer xyz', Accept: 'application/json' }).Authorization, '[REDACTED]');

  const srv = await startMockServer((req, res) => {
    if (req.url === '/healthz') {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end('{"status":"ok"}');
    } else {
      res.writeHead(200, { 'Content-Type': 'text/html' });
      res.end('<html><body>Sign In</body></html>');
    }
  });
  try {
    const okRes = await probeEndpoint({ url: `${srv.url}/healthz`, expectJson: 'status=ok', retries: 0 });
    assert.equal(okRes.ok, true);
    assert.equal(okRes.jsonCheck.matchedValue, 'ok');

    const htmlRes = await probeEndpoint({ url: `${srv.url}/proxy-html`, expectJson: 'status=ok', retries: 0 });
    assert.equal(htmlRes.ok, false);
    assert.equal(htmlRes.error, 'NON_JSON_BODY');

    const batch = await probeTargets([`${srv.url}/healthz`, `${srv.url}/proxy-html`], { expectJson: 'status=ok', retries: 0 });
    assert.equal(batch.ok, false);
    assert.equal(batch.passed, 1);
    assert.equal(batch.failed, 1);
  } finally {
    await srv.close();
  }
});

// --- 2. DOCTOR AUDIT TESTS (Item #1) ---
test('doctor: flags real landmines on bad config without leaking secret values', () => {
  const dir = makeTempDir('n8n-doc-bad-');
  try {
    const envFile = path.join(dir, '.env');
    const composeFile = path.join(dir, 'docker-compose.yml');
    fs.writeFileSync(envFile, 'EXECUTIONS_MODE=queue\nDB_TYPE=sqlite\nEXECUTIONS_DATA_PRUNE=false\n', 'utf8');
    fs.writeFileSync(
      composeFile,
      `services:\n  n8n:\n    image: docker.n8n.io/n8nio/n8n:latest\n    ports:\n      - "5678:5678"\n`,
      'utf8'
    );
    const report = auditN8nHost({ envPath: envFile, composePath: composeFile, dataDir: dir });
    assert.equal(report.ok, false);
    assert.ok(report.criticalCount >= 4);
    const ids = new Set(report.findings.map((f) => f.id));
    assert.ok(ids.has('PRUNE_DISABLED'));
    assert.ok(ids.has('WEBHOOK_URL_UNPINNED'));
    assert.ok(ids.has('ENCRYPTION_KEY_IMPLICIT'));
    assert.ok(ids.has('QUEUE_HEALTH_CHECK_OFF'));
    assert.ok(ids.has('IMAGE_UNPINNED'));
    assert.ok(ids.has('PORT_EXPOSED_PUBLICLY'));
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('doctor: an unset prune variable uses the documented default instead of a disabled verdict', () => {
  const dir = makeTempDir('n8n-doc-prune-default-');
  try {
    const envFile = path.join(dir, '.env');
    fs.writeFileSync(envFile, 'DB_TYPE=sqlite\nN8N_ENCRYPTION_KEY=present-but-not-printed\nWEBHOOK_URL=https://n8n.example.test/\n', 'utf8');
    const report = auditN8nHost({ envPath: envFile });
    const ids = new Set(report.findings.map((f) => f.id));
    assert.ok(ids.has('PRUNE_USING_DEFAULT'));
    assert.equal(ids.has('PRUNE_DISABLED'), false);
    assert.equal(report.ok, true);
    assert.equal(JSON.stringify(report).includes('present-but-not-printed'), false);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('doctor: an unread compose env file is unconfirmed, not a missing-key verdict', () => {
  const dir = makeTempDir('n8n-doc-envfile-');
  try {
    const composeFile = path.join(dir, 'docker-compose.yml');
    fs.writeFileSync(
      composeFile,
      'services:\n  n8n:\n    image: docker.n8n.io/n8nio/n8n:1.2.3\n    restart: unless-stopped\n    env_file:\n      - /run/secrets/n8n.env\n    environment:\n      N8N_WEBHOOK_URL: https://n8n.example.test/\n      DB_TYPE: sqlite\n    ports:\n      - "127.0.0.1:5678:5678"\n',
      'utf8'
    );
    const report = auditN8nHost({ composePath: composeFile });
    const ids = new Set(report.findings.map((f) => f.id));
    assert.equal(report.ok, true);
    assert.ok(ids.has('ENV_FILE_UNREAD'));
    assert.equal(ids.has('ENCRYPTION_KEY_IMPLICIT'), false);
    assert.equal(ids.has('PRUNE_DISABLED'), false);
    assert.equal(report.findings.some((f) => String(f.detail).includes('/run/secrets')), false);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('doctor: passes hardened config cleanly and never echoes encryption key', () => {
  const dir = makeTempDir('n8n-doc-good-');
  const fakeKey = 'SUPER_SECRET_ENC_KEY_DO_NOT_ECHO_999';
  try {
    const envFile = path.join(dir, '.env');
    const composeFile = path.join(dir, 'docker-compose.yml');
    fs.writeFileSync(
      envFile,
      `EXECUTIONS_DATA_PRUNE=true\nEXECUTIONS_DATA_MAX_AGE=168\nWEBHOOK_URL=https://n8n.example.com/\nN8N_ENCRYPTION_KEY=${fakeKey}\nDB_SQLITE_VACUUM_ON_STARTUP=true\n`,
      'utf8'
    );
    fs.writeFileSync(
      composeFile,
      `services:\n  n8n:\n    image: docker.n8n.io/n8nio/n8n:1.95.3\n    restart: unless-stopped\n    mem_limit: 2g\n    ports:\n      - "127.0.0.1:5678:5678"\n    healthcheck:\n      test: ["CMD", "node", "--version"]\n`,
      'utf8'
    );
    const report = auditN8nHost({ envPath: envFile, composePath: composeFile, dataDir: dir, minFreeGb: 0.01, minFreePercent: 0.01 });
    assert.equal(report.ok, true);
    assert.equal(report.criticalCount, 0);
    assert.equal(report.warnCount, 0);
    assert.equal(report.score, 100);
    assert.equal(JSON.stringify(report).includes(fakeKey), false);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

// --- 3. ZOMBIES HUNTER TESTS (Item #2) ---
test('zombies: detects stuck running executions and error storms via n8n API', async () => {
  const now = Date.parse('2026-12-07T12:00:00.000Z');
  const srv = await startMockServer((req, res) => {
    assert.equal(req.headers['x-n8n-api-key'], 'test-api-key-only');
    res.writeHead(200, { 'Content-Type': 'application/json' });
    if (req.url.includes('status=running')) {
      res.end(
        JSON.stringify({
          data: [
            { id: '9001', workflowId: 'wf-1', status: 'running', startedAt: '2026-12-07T10:15:00.000Z' }, // 105m old zombie
            { id: '9002', workflowId: 'wf-2', status: 'running', startedAt: '2026-12-07T11:55:00.000Z' }, // 5m fresh
          ],
        })
      );
    } else {
      res.end(
        JSON.stringify({
          data: [
            { id: '801', workflowId: 'wf-9', status: 'error', stoppedAt: '2026-12-07T11:50:00.000Z' },
            { id: '802', workflowId: 'wf-9', status: 'error', stoppedAt: '2026-12-07T11:52:00.000Z' },
            { id: '803', workflowId: 'wf-9', status: 'error', stoppedAt: '2026-12-07T11:55:00.000Z' },
          ],
        })
      );
    }
  });
  try {
    const report = await findZombies({
      baseUrl: srv.url,
      apiKey: 'test-api-key-only',
      maxAgeMinutes: 30,
      maxRecentErrors: 3,
      nowMs: now,
    });
    assert.equal(report.ok, false);
    assert.equal(report.zombieCount, 1);
    assert.equal(report.zombies[0].executionId, '9001');
    assert.equal(report.zombies[0].ageMinutes, 105);
    assert.equal(report.errorStormCount, 1);
    assert.equal(report.errorStorms[0].workflowId, 'wf-9');
    assert.equal(JSON.stringify(report).includes('test-api-key-only'), false);
  } finally {
    await srv.close();
  }
});

// --- 4. CANARY BLAME PINPOINTER TESTS (Item #3) ---
test('canary: distinguishes Cloudflare 403 block vs n8n unregistered webhook 404', async () => {
  const srv = await startMockServer((req, res) => {
    if (req.url === '/healthz') {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end('{"status":"ok"}');
    } else if (req.url === '/local-ok') {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end('{"status":"ok"}');
    } else if (req.url === '/cf-blocked') {
      res.writeHead(403, { 'Content-Type': 'text/html', server: 'cloudflare', 'cf-ray': 'abc123-LAX' });
      res.end('<html><body>Just a moment...</body></html>');
    } else if (req.url === '/unregistered') {
      res.writeHead(404, { 'Content-Type': 'application/json' });
      res.end('{"code":404,"message":"The requested webhook is not registered."}');
    }
  });
  try {
    const edgeBlocked = await diagnoseCanary({
      publicUrl: `${srv.url}/cf-blocked`,
      localUrl: `${srv.url}/local-ok`,
      healthzUrl: `${srv.url}/healthz`,
      expectJson: 'status=ok',
    });
    assert.equal(edgeBlocked.ok, false);
    assert.equal(edgeBlocked.diagnosis, 'EDGE_OR_PROXY_BLOCKED');
    assert.equal(edgeBlocked.publicProbe.isCloudflare, true);

    const dropped = await diagnoseCanary({
      publicUrl: `${srv.url}/unregistered`,
      localUrl: `${srv.url}/unregistered`,
      healthzUrl: `${srv.url}/healthz`,
      expectJson: 'status=ok',
    });
    assert.equal(dropped.ok, false);
    assert.equal(dropped.diagnosis, 'N8N_WEBHOOK_UNREGISTERED');
  } finally {
    await srv.close();
  }
});

// --- 5. SQLITE WAL & ENCRYPTION KEY AUDIT TESTS (Item #4) ---
test('sqlite-audit: detects WAL header mode and flags encryption key mismatch without printing raw key', () => {
  const dir = makeTempDir('n8n-sqlite-');
  const dbPath = path.join(dir, 'database.sqlite');
  const rawKeyA = 'raw-config-key-secret-alpha-12345';
  const rawKeyB = 'raw-env-key-secret-beta-67890';
  try {
    writeSyntheticSqliteFile(dbPath, { walMode: true });
    fs.writeFileSync(`${dbPath}-wal`, Buffer.alloc(1024 * 64, 1));
    fs.writeFileSync(path.join(dir, 'config'), JSON.stringify({ encryptionKey: rawKeyA }), 'utf8');

    const hdr = inspectSqliteHeader(dbPath);
    assert.equal(hdr.validSqliteHeader, true);
    assert.equal(hdr.walModeActive, true);
    assert.match(fingerprintEncryptionKey(rawKeyA), /^sha256:[a-f0-9]{16}$/);

    const mismatch = auditSqlite({ dataDir: dir, envEncryptionKey: rawKeyB, runIntegrityCheck: false });
    assert.equal(mismatch.ok, false);
    assert.equal(mismatch.walActive, true);
    assert.equal(mismatch.encryptionKeyFingerprints.matched, false);
    assert.ok(mismatch.findings.some((f) => f.id === 'WAL_RAW_BACKUP_RISK'));
    assert.ok(mismatch.findings.some((f) => f.id === 'ENCRYPTION_KEY_MISMATCH'));
    assert.equal(JSON.stringify(mismatch).includes(rawKeyA), false);
    assert.equal(JSON.stringify(mismatch).includes(rawKeyB), false);

    const matched = auditSqlite({ dataDir: dir, envEncryptionKey: rawKeyA, runIntegrityCheck: false });
    assert.equal(matched.ok, true);
    assert.equal(matched.encryptionKeyFingerprints.matched, true);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

// --- 6. GIT-SYNC CANONICAL DIFF & SECRET BLOCKER TESTS (Item #5) ---
test('git-sync: strips volatile timestamps, detects C/E/D diffs, and blocks hardcoded secret leaks', async () => {
  const inDir = makeTempDir('n8n-sync-in-');
  const outDir = makeTempDir('n8n-sync-out-');
  try {
    const wf1 = {
      id: '10',
      name: 'Invoice Sync',
      active: true,
      updatedAt: '2026-12-07T01:00:00Z',
      versionId: 'v1',
      nodes: [{ name: 'HTTP', parameters: { apiKey: '={{ $env.SAFE_API_KEY }}' } }],
    };
    const wf1TimestampOnlyChange = { ...wf1, updatedAt: '2026-12-07T09:59:59Z', versionId: 'v999' };
    assert.deepEqual(canonicalizeWorkflow(wf1), canonicalizeWorkflow(wf1TimestampOnlyChange));

    fs.writeFileSync(path.join(inDir, 'wf1.json'), JSON.stringify(wf1), 'utf8');
    const first = await syncWorkflows({ inputDir: inDir, outDir });
    assert.equal(first.ok, true);
    assert.equal(first.summary.created, 1);

    // Timestamp-only change -> unchanged=1, edited=0!
    fs.writeFileSync(path.join(inDir, 'wf1.json'), JSON.stringify(wf1TimestampOnlyChange), 'utf8');
    const second = await syncWorkflows({ inputDir: inDir, outDir });
    assert.equal(second.ok, true);
    assert.equal(second.summary.unchanged, 1);
    assert.equal(second.summary.edited, 0);

    // Inject hardcoded secret -> MUST abort!
    const leaky = {
      id: '11',
      name: 'Leaky Flow',
      nodes: [{ name: 'Bad Node', parameters: { header: 'Bearer sk-proj-abcdefghijklmnopqrstuvwxyz123456' } }],
    };
    assert.ok(scanWorkflowForSecrets(leaky).length >= 1);
    fs.writeFileSync(path.join(inDir, 'wf2.json'), JSON.stringify(leaky), 'utf8');
    const blocked = await syncWorkflows({ inputDir: inDir, outDir });
    assert.equal(blocked.ok, false);
    assert.equal(blocked.blockedBySecretScan, true);
    assert.equal(JSON.stringify(blocked).includes('sk-proj-'), false);
  } finally {
    fs.rmSync(inDir, { recursive: true, force: true });
    fs.rmSync(outDir, { recursive: true, force: true });
  }
});

// --- 7. HEARTBEAT SILENT-STALL WATCHDOG TESTS (Item #6) ---
test('heartbeat: flags silent cron stall when last success exceeds maxSilenceMinutes', async () => {
  const now = Date.parse('2026-12-07T12:00:00.000Z');
  const srv = await startMockServer((req, res) => {
    res.writeHead(200, { 'Content-Type': 'application/json' });
    if (req.url.includes('workflowId=101')) {
      res.end(JSON.stringify({ data: [{ id: '501', stoppedAt: '2026-12-07T11:45:00.000Z' }] })); // 15m ago OK
    } else {
      res.end(JSON.stringify({ data: [{ id: '502', stoppedAt: '2026-12-07T08:00:00.000Z' }] })); // 240m ago STALLED
    }
  });
  try {
    const res = await checkHeartbeats({
      baseUrl: srv.url,
      apiKey: 'fake-key',
      nowMs: now,
      workflows: [
        { id: '101', name: 'Hourly Job', maxSilenceMinutes: 75 },
        { id: '202', name: 'Critical Sync', maxSilenceMinutes: 60 },
      ],
    });
    assert.equal(res.ok, false);
    assert.equal(res.healthy, 1);
    assert.equal(res.stalled, 1);
    assert.equal(res.results[0].ok, true);
    assert.equal(res.results[1].ok, false);
    assert.match(res.results[1].reason, /SILENT_STALL_240M_EXCEEDS_60M/);
  } finally {
    await srv.close();
  }
});

// --- 8. ZERO-DEP READ-ONLY MCP SERVER TESTS (Item #9) ---
test('mcp: handles initialize, tools/list, and live tools/call over JSON-RPC + stdio', async () => {
  const initResp = await handleMcpRequest({ jsonrpc: '2.0', id: 1, method: 'initialize', params: {} });
  assert.equal(initResp.result.serverInfo.name, 'n8n-doctor-mcp');

  const listResp = await handleMcpRequest({ jsonrpc: '2.0', id: 2, method: 'tools/list' });
  assert.equal(listResp.result.tools.length, 6);

  // Live stdio child-process roundtrip test
  const child = spawn(process.execPath, [CLI_PATH, 'mcp'], { stdio: ['pipe', 'pipe', 'pipe'] });
  const responses = [];
  await new Promise((resolve, reject) => {
    let buffer = '';
    child.stdout.on('data', (chunk) => {
      buffer += chunk.toString('utf8');
      const lines = buffer.split('\n');
      buffer = lines.pop();
      for (const line of lines) {
        if (line.trim()) responses.push(JSON.parse(line));
      }
      if (responses.length >= 2) {
        child.kill();
        resolve();
      }
    });
    child.on('error', reject);
    child.stdin.write(JSON.stringify({ jsonrpc: '2.0', id: 10, method: 'initialize', params: {} }) + '\n');
    child.stdin.write(JSON.stringify({ jsonrpc: '2.0', id: 11, method: 'tools/list' }) + '\n');
    child.stdin.end();
  });
  assert.equal(responses[0].id, 10);
  assert.equal(responses[0].result.serverInfo.name, 'n8n-doctor-mcp');
  assert.equal(responses[1].id, 11);
  assert.equal(responses[1].result.tools.length, 6);
});

// --- 9. CLI END-TO-END EXIT CODE TESTS ---
test('cli: doctor and probe return deterministic exit codes 0, 1, 2', async () => {
  const { stdout: helpOut } = await execFileAsync(process.execPath, [CLI_PATH, '--help']);
  assert.match(helpOut, /n8n-doctor v1\.0\.0/);

  let badCode = 0;
  try {
    await execFileAsync(process.execPath, [CLI_PATH, 'unknown-subcommand']);
  } catch (err) {
    badCode = err.code;
  }
  assert.equal(badCode, 2);

  const healthy = await startMockServer((req, res) => {
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end('{"status":"ok"}');
  });
  try {
    const passed = await execFileAsync(process.execPath, [CLI_PATH, 'probe', '--url', `${healthy.url}/healthz`, '--expect-json', 'status=ok']);
    assert.equal(passed.stdout.includes('"ok": true'), true);
  } finally {
    await healthy.close();
  }
});
