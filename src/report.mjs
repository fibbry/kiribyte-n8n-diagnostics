/**
 * One customer-facing diagnosis built from checks that already exist.
 * It does not probe, back up, or talk to n8n. Callers pass results from
 * doctor, sqlite-audit, probe, canary, heartbeat, and zombies.
 * Secret-shaped strings are removed before anything is returned.
 */

const SEVERITY_RANK = { CRITICAL: 0, WARN: 1, INFO: 2 };

const SECRET_RE = /sk-[A-Za-z0-9_-]{8,}|AIza[A-Za-z0-9_-]{16,}|eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+|-----BEGIN [A-Z ]*PRIVATE KEY-----/g;

function isSecretKey(key) {
  return /encryptionkey|password|secret|token|apikey|credential/i.test(String(key).replace(/[_-]/g, ''));
}

export function redactSecrets(value) {
  if (typeof value === 'string') return value.replace(SECRET_RE, '[redacted]');
  if (Array.isArray(value)) return value.map(redactSecrets);
  if (value && typeof value === 'object') {
    const out = {};
    for (const [key, child] of Object.entries(value)) {
      if (isSecretKey(key) && typeof child === 'string' && child.length > 0) out[key] = '[redacted]';
      else out[key] = redactSecrets(child);
    }
    return out;
  }
  return value;
}

function pushFinding(actions, source, finding) {
  if (!finding || finding.severity === 'OK') return;
  actions.push({
    severity: finding.severity || 'WARN',
    source,
    id: finding.id || 'UNSPECIFIED',
    title: finding.title || finding.message || finding.id || source,
    action: finding.fix || null,
  });
}

function addNamed(checks, actions, name, report, collect) {
  if (!report) {
    checks.push({ name, present: false, ok: null });
    return;
  }
  checks.push({ name, present: true, ok: report.ok !== false, simulated: report.simulated === true });
  collect(report);
}

export function normalizeBundle(raw) {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return {};
  const named = {};
  for (const key of ['doctor', 'sqlite', 'probe', 'canary', 'heartbeat', 'zombies']) {
    if (raw[key] && typeof raw[key] === 'object') named[key] = raw[key];
  }
  const looksLikeProbe = !named.probe && (Array.isArray(raw.results) || typeof raw.url === 'string' || typeof raw.latencyMs === 'number');
  if (looksLikeProbe) named.probe = raw;
  return named;
}

export function buildCustomerReport(parts = {}) {
  const checks = [];
  const actions = [];

  addNamed(checks, actions, 'doctor', parts.doctor, (report) => {
    for (const finding of report.findings || []) pushFinding(actions, 'doctor', finding);
  });
  addNamed(checks, actions, 'sqlite', parts.sqlite, (report) => {
    for (const finding of report.findings || []) pushFinding(actions, 'sqlite', finding);
  });
  addNamed(checks, actions, 'probe', parts.probe, (report) => {
    const rows = Array.isArray(report.results) ? report.results : [report];
    for (const row of rows) {
      if (row.ok !== false) continue;
      actions.push({
        severity: 'WARN',
        source: 'probe',
        id: row.error || 'PROBE_FAILED',
        title: `${row.name || row.url || 'probe'} failed`,
        action: 'Confirm the URL returns the expected JSON status, not an HTML proxy page.',
      });
    }
  });
  addNamed(checks, actions, 'canary', parts.canary, (report) => {
    if (report.ok !== false) return;
    actions.push({
      severity: 'WARN',
      source: 'canary',
      id: report.diagnosis || 'CANARY_FAILED',
      title: report.explanation || report.diagnosis || 'Canary failed',
      action: report.recommendedAction || null,
    });
  });
  addNamed(checks, actions, 'heartbeat', parts.heartbeat, (report) => {
    for (const row of report.results || []) {
      if (row.ok !== false) continue;
      actions.push({
        severity: 'WARN',
        source: 'heartbeat',
        id: row.reason || 'HEARTBEAT_STALL',
        title: `${row.name || row.workflowId} has no recent success`,
        action: 'Open the workflow execution list and confirm the schedule still completes.',
      });
    }
  });
  addNamed(checks, actions, 'zombies', parts.zombies, (report) => {
    for (const zombie of report.zombies || []) {
      actions.push({
        severity: 'CRITICAL',
        source: 'zombies',
        id: 'STUCK_RUNNING',
        title: `Execution ${zombie.executionId} is still running`,
        action: 'Inspect that execution before restarting the stack.',
      });
    }
    for (const storm of report.errorStorms || []) {
      actions.push({
        severity: 'WARN',
        source: 'zombies',
        id: 'ERROR_STORM',
        title: `Workflow ${storm.workflowId} has ${storm.errorCount} recent errors`,
        action: 'Read the latest execution error in n8n. This report does not copy the error body.',
      });
    }
  });

  const present = checks.filter((check) => check.present);
  actions.sort((a, b) => (SEVERITY_RANK[a.severity] ?? 9) - (SEVERITY_RANK[b.severity] ?? 9));
  const critical = actions.filter((item) => item.severity === 'CRITICAL').length;
  const warning = actions.filter((item) => item.severity === 'WARN').length;
  const checksPassed = present.length > 0 && present.every((check) => check.ok) && critical === 0;
  const productionReady = checks.every((check) => check.present && check.ok && !check.simulated) && critical === 0;

  return redactSecrets({
    ok: checksPassed,
    productionReady,
    audience: 'customer',
    secretsIncluded: false,
    error: present.length === 0 ? 'NO_CHECKS' : null,
    scope: productionReady ? 'full' : 'partial',
    summary: { critical, warning, checksRun: present.length, checksSkipped: checks.length - present.length },
    checks,
    nextActions: actions,
  });
}
