import assert from 'node:assert/strict';
import test from 'node:test';
import { buildCustomerReport, normalizeBundle } from '../src/report.mjs';
import { runCli } from '../bin/n8n-doctor.mjs';

const KEY = `sk-${'a'.repeat(24)}`;

test('customer report ranks actions and strips secret text', () => {
  const report = buildCustomerReport({
    doctor: {
      ok: false,
      findings: [
        { id: 'DISK', severity: 'OK', title: 'disk fine' },
        { id: 'KEY_LEAK', severity: 'CRITICAL', title: 'bad config', detail: `embedded ${KEY}`, fix: 'rotate the key' },
      ],
    },
    canary: {
      ok: false,
      diagnosis: 'EDGE_OR_PROXY_BLOCKED',
      explanation: 'public edge blocked the webhook',
      recommendedAction: 'Check the proxy rule.',
    },
  });
  const text = JSON.stringify(report);
  assert.equal(text.includes(KEY), false);
  assert.equal(report.secretsIncluded, false);
  assert.equal(report.ok, false);
  assert.equal(report.nextActions[0].id, 'KEY_LEAK');
  assert.equal(report.nextActions[0].action, 'rotate the key');
  assert.equal(report.nextActions[1].id, 'EDGE_OR_PROXY_BLOCKED');
  assert.equal(report.summary.critical, 1);
  assert.equal(report.summary.warning, 1);
  assert.equal(report.checks.find((check) => check.name === 'sqlite').present, false);
});

test('a passing subset is not a production-ready verdict', () => {
  const report = buildCustomerReport({
    doctor: { ok: true, findings: [{ id: 'PRUNE_OK', severity: 'OK', title: 'prune on' }] },
  });
  assert.equal(report.ok, true);
  assert.equal(report.productionReady, false);
  assert.equal(report.scope, 'partial');
});

test('a simulated check cannot make the report production ready', () => {
  const report = buildCustomerReport({
    doctor: { ok: true, simulated: true, findings: [] },
    sqlite: { ok: true, findings: [] },
    probe: { ok: true, results: [] },
    canary: { ok: true },
    heartbeat: { ok: true, stalls: [] },
    zombies: { ok: true, zombies: [], errorStorms: [] },
  });
  assert.equal(report.checks.find((check) => check.name === 'doctor').simulated, true);
  assert.equal(report.productionReady, false);
});

test('a raw probe result file is accepted as the probe check', () => {
  const named = normalizeBundle({ ok: true, url: 'http://127.0.0.1:5678/healthz', latencyMs: 4, results: [] });
  const report = buildCustomerReport(named);
  assert.equal(report.checks.find((check) => check.name === 'probe').present, true);
  assert.equal(report.checks.find((check) => check.name === 'probe').ok, true);
  assert.equal(report.productionReady, false);
});

test('a report with no checks does not claim the instance is healthy', () => {
  const report = buildCustomerReport({});
  assert.equal(report.ok, false);
  assert.equal(report.error, 'NO_CHECKS');
});

test('cli report runs the offline doctor and does not claim a healthy instance', async () => {
  const chunks = [];
  const original = process.stdout.write;
  process.stdout.write = (chunk) => { chunks.push(String(chunk)); return true; };
  try {
    const code = await runCli(['report']);
    const text = chunks.join('');
    assert.equal(code, 1);
    assert.match(text, /"audience": "customer"/);
    assert.match(text, /PRUNE_USING_DEFAULT/);
    assert.match(text, /"productionReady": false/);
    assert.equal(text.includes(KEY), false);
  } finally {
    process.stdout.write = original;
  }
});
