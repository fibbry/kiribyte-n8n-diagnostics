/**
 * n8n-doctor — Free Semantic Workflow Git Snapshot, Canonical C/E/D Diff & Secret Leak Gate (Item #5).
 * Solves the community pain point of Git versioning being paywalled while preventing accidental
 * secret leaks and timestamp-only diff noise.
 * License: MIT (https://kiribyte.com)
 */
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';

const VOLATILE_ROOT_KEYS = new Set(['updatedAt', 'createdAt', 'versionId', 'triggerCount', 'shared', 'pinData']);

const SECRET_RULES = [
  { id: 'OPENAI_OR_SK_KEY', re: /\bsk-(?:proj-|live-|test-)?[A-Za-z0-9_-]{20,}\b/ },
  { id: 'GITHUB_TOKEN', re: /\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b/ },
  { id: 'AWS_ACCESS_KEY', re: /\bAKIA[0-9A-Z]{16}\b/ },
  { id: 'GOOGLE_API_KEY', re: /\bAIza[0-9A-Za-z_-]{25,}\b/ },
  { id: 'SLACK_TOKEN', re: /\bxox[baprs]-[0-9A-Za-z-]{15,}\b/ },
  { id: 'PRIVATE_KEY_PEM', re: /-----BEGIN [A-Z ]*PRIVATE KEY-----/ },
  { id: 'BEARER_LITERAL', re: /\bBearer\s+[A-Za-z0-9._-]{20,}\b/i },
];

const SENSITIVE_FIELD_NAME_RE = /^(apiKey|api_key|password|secret|accessToken|access_token|privateKey|token|authorization)$/i;

function sortKeysDeep(value) {
  if (Array.isArray(value)) return value.map(sortKeysDeep);
  if (value && typeof value === 'object') {
    const out = {};
    for (const k of Object.keys(value).sort()) {
      out[k] = sortKeysDeep(value[k]);
    }
    return out;
  }
  return value;
}

export function canonicalizeWorkflow(workflow) {
  const clone = {};
  for (const [k, v] of Object.entries(workflow || {})) {
    if (VOLATILE_ROOT_KEYS.has(k)) continue;
    if (k === 'meta' && v && typeof v === 'object') {
      const cleanMeta = { ...v };
      delete cleanMeta.instanceId;
      clone.meta = cleanMeta;
      continue;
    }
    clone[k] = v;
  }
  return sortKeysDeep(clone);
}

function isSafeExpression(str) {
  const s = String(str).trim();
  return s.startsWith('={{') || s.startsWith('{{') || /^\$[a-z]+/i.test(s) || /^REPLACE_WITH_/i.test(s) || /^YOUR_/i.test(s);
}

export function scanWorkflowForSecrets(workflow) {
  const leaks = [];
  const workflowName = workflow?.name || String(workflow?.id || 'unnamed');

  function walk(val, fieldPath) {
    if (typeof val === 'string') {
      if (isSafeExpression(val)) return;
      for (const rule of SECRET_RULES) {
        if (rule.re.test(val)) {
          leaks.push({ workflowName, fieldPath, rule: rule.id, preview: '[REDACTED_SECRET]' });
        }
      }
      return;
    }
    if (Array.isArray(val)) {
      val.forEach((item, idx) => walk(item, `${fieldPath}[${idx}]`));
      return;
    }
    if (val && typeof val === 'object') {
      for (const [k, v] of Object.entries(val)) {
        const nextPath = fieldPath ? `${fieldPath}.${k}` : k;
        if (
          typeof v === 'string' &&
          SENSITIVE_FIELD_NAME_RE.test(k) &&
          v.trim().length >= 12 &&
          !isSafeExpression(v) &&
          !/^(true|false|null|none|example|placeholder)$/i.test(v.trim())
        ) {
          leaks.push({ workflowName, fieldPath: nextPath, rule: 'HARDCODED_SENSITIVE_FIELD', preview: '[REDACTED_SECRET]' });
        } else {
          walk(v, nextPath);
        }
      }
    }
  }

  walk(workflow, '');
  return leaks;
}

function safeSlug(name, id) {
  const base = String(name || 'workflow')
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^-+|-+$/g, '')
    .slice(0, 48) || 'workflow';
  const idPart = String(id || 'local').replace(/[^a-zA-Z0-9_-]/g, '');
  return `${idPart}-${base}.json`;
}

async function fetchWorkflowsFromApi(baseUrl, apiKey, timeoutMs, fetchImpl) {
  const cleanBase = String(baseUrl).replace(/\/+$/, '');
  const all = [];
  let cursor = null;

  for (let page = 0; page < 50; page++) {
    const qs = new URLSearchParams({ limit: '100' });
    if (cursor) qs.set('cursor', cursor);
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), timeoutMs);
    try {
      const res = await fetchImpl(`${cleanBase}/api/v1/workflows?${qs.toString()}`, {
        method: 'GET',
        headers: { Accept: 'application/json', 'X-N8N-API-KEY': apiKey },
        signal: controller.signal,
      });
      const text = await res.text();
      if (!res.ok) throw new Error(`N8N_API_HTTP_${res.status}: ${text.slice(0, 160)}`);
      const payload = JSON.parse(text);
      const batch = Array.isArray(payload?.data) ? payload.data : Array.isArray(payload) ? payload : [];
      all.push(...batch);
      cursor = payload?.nextCursor || null;
      if (!cursor || batch.length === 0) break;
    } finally {
      clearTimeout(timer);
    }
  }

  return all;
}

function loadWorkflowsFromDir(inputDir) {
  const dir = path.resolve(inputDir);
  if (!fs.existsSync(dir)) throw new Error(`INPUT_DIR_NOT_FOUND: ${dir}`);
  const files = fs.readdirSync(dir).filter((f) => f.endsWith('.json') && f !== 'index.json').sort();
  return files.map((file) => JSON.parse(fs.readFileSync(path.join(dir, file), 'utf8')));
}

export async function syncWorkflows({
  baseUrl = null,
  apiKey = null,
  inputDir = null,
  outDir,
  dryRun = false,
  timeoutMs = 10000,
  fetchImpl = globalThis.fetch,
}) {
  if (!outDir) throw new Error('MISSING_OUT_DIR: Provide --out-dir <directory>');
  const resolvedOut = path.resolve(outDir);

  let rawWorkflows;
  if (inputDir) {
    rawWorkflows = loadWorkflowsFromDir(inputDir);
  } else {
    if (!baseUrl || !/^https?:\/\//i.test(String(baseUrl))) {
      throw new Error('INVALID_SOURCE: Provide either --base-url + --api-key or --input-dir');
    }
    if (!apiKey) throw new Error('MISSING_API_KEY: Provide --api-key or set N8N_API_KEY');
    rawWorkflows = await fetchWorkflowsFromApi(baseUrl, apiKey, timeoutMs, fetchImpl);
  }

  // Mandatory hardcoded-secret leak scan BEFORE any file write!
  const allLeaks = [];
  for (const wf of rawWorkflows) {
    allLeaks.push(...scanWorkflowForSecrets(wf));
  }
  if (allLeaks.length > 0) {
    return {
      ok: false,
      blockedBySecretScan: true,
      leakCount: allLeaks.length,
      leaks: allLeaks,
      message: 'Sync ABORTED: Hardcoded secret(s) detected in workflow JSON. Replace with n8n Credentials or {{ $env.* }} before committing to Git.',
      checkedAt: new Date().toISOString(),
    };
  }

  const indexPath = path.join(resolvedOut, 'index.json');
  const prevIndex = fs.existsSync(indexPath) ? JSON.parse(fs.readFileSync(indexPath, 'utf8')) : { workflows: {} };
  const prevMap = prevIndex.workflows || {};

  const nextMap = {};
  const created = [];
  const edited = [];
  const unchanged = [];
  const deleted = [];
  const pendingWrites = [];

  for (const wf of rawWorkflows) {
    const id = String(wf.id ?? wf.name ?? 'unnamed');
    const canonical = canonicalizeWorkflow(wf);
    const jsonText = JSON.stringify(canonical, null, 2) + '\n';
    const sha256 = crypto.createHash('sha256').update(jsonText, 'utf8').digest('hex');
    const filename = safeSlug(wf.name, id);
    const prev = prevMap[id];

    nextMap[id] = { id, name: wf.name || id, active: Boolean(wf.active), filename, sha256 };

    if (!prev) {
      created.push({ id, name: wf.name || id, filename });
      pendingWrites.push({ filename, jsonText, oldFilename: null });
    } else if (prev.sha256 !== sha256 || prev.filename !== filename) {
      edited.push({ id, name: wf.name || id, filename, previousFilename: prev.filename });
      pendingWrites.push({ filename, jsonText, oldFilename: prev.filename !== filename ? prev.filename : null });
    } else {
      unchanged.push({ id, name: wf.name || id, filename });
    }
  }

  for (const [id, prev] of Object.entries(prevMap)) {
    if (!nextMap[id]) {
      deleted.push({ id, name: prev.name, filename: prev.filename });
    }
  }

  if (!dryRun) {
    fs.mkdirSync(resolvedOut, { recursive: true });
    for (const w of pendingWrites) {
      if (w.oldFilename) {
        const oldPath = path.join(resolvedOut, w.oldFilename);
        if (fs.existsSync(oldPath)) fs.unlinkSync(oldPath);
      }
      fs.writeFileSync(path.join(resolvedOut, w.filename), w.jsonText, 'utf8');
    }
    for (const d of deleted) {
      const delPath = path.join(resolvedOut, d.filename);
      if (fs.existsSync(delPath)) fs.unlinkSync(delPath);
    }
    fs.writeFileSync(
      indexPath,
      JSON.stringify({ schemaVersion: 1, updatedAt: new Date().toISOString(), count: Object.keys(nextMap).length, workflows: nextMap }, null, 2) + '\n',
      'utf8'
    );
  }

  return {
    ok: true,
    blockedBySecretScan: false,
    dryRun,
    outDir: resolvedOut,
    totalWorkflows: rawWorkflows.length,
    summary: {
      created: created.length,
      edited: edited.length,
      deleted: deleted.length,
      unchanged: unchanged.length,
    },
    created,
    edited,
    deleted,
    checkedAt: new Date().toISOString(),
  };
}
