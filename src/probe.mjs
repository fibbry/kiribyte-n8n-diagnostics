/**
 * n8n-doctor — HTTP & JSON readiness probe module (zero dependencies, Node 20+).
 * License: MIT (https://kiribyte.com)
 */

const SENSITIVE_HEADER_RE = /^(authorization|proxy-authorization|cookie|set-cookie|x-api-key|x-n8n-api-key|x-auth-token|x-kiribyte-token|api-key|apikey|token|secret)$/i;

export function compileStatusMatcher(spec = '200-299') {
  const raw = String(spec ?? '200-299').trim();
  if (!raw) throw new Error('INVALID_STATUS_SPEC: Expected status specification cannot be empty');

  const checks = raw.split(',').map((part) => {
    const token = part.trim();
    const rangeMatch = /^(\d{3})-(\d{3})$/.exec(token);
    if (rangeMatch) {
      const min = Number(rangeMatch[1]);
      const max = Number(rangeMatch[2]);
      if (min > max) throw new Error(`INVALID_STATUS_SPEC: Range ${token} has min > max`);
      return (code) => code >= min && code <= max;
    }
    if (/^\d{3}$/.test(token)) {
      const exact = Number(token);
      return (code) => code === exact;
    }
    throw new Error(`INVALID_STATUS_SPEC: Unsupported status token "${token}"`);
  });

  return (status) => checks.some((fn) => fn(status));
}

export function getNestedValue(obj, dotPath) {
  const parts = String(dotPath).split('.').filter(Boolean);
  let cur = obj;
  for (const key of parts) {
    if (cur === null || typeof cur !== 'object' || !Object.prototype.hasOwnProperty.call(cur, key)) {
      return { found: false, value: undefined };
    }
    cur = cur[key];
  }
  return { found: true, value: cur };
}

export function parseJsonExpectation(spec) {
  if (!spec || !String(spec).trim()) return null;
  const raw = String(spec).trim();
  const eqIdx = raw.indexOf('=');
  if (eqIdx === -1) return { key: raw, expected: null };
  const key = raw.slice(0, eqIdx).trim();
  const expected = raw.slice(eqIdx + 1).trim();
  if (!key) throw new Error(`INVALID_JSON_EXPECTATION: Missing key in "${raw}"`);
  return { key, expected };
}

export function redactHeaders(headers = {}) {
  const out = {};
  for (const [k, v] of Object.entries(headers || {})) {
    out[k] = SENSITIVE_HEADER_RE.test(k) || /token|secret|key|auth|pass/i.test(k) ? '[REDACTED]' : String(v);
  }
  return out;
}

export async function probeEndpoint({
  name = null,
  url,
  method = 'GET',
  headers = {},
  timeoutMs = 4000,
  retries = 2,
  retryDelayMs = 300,
  expectedStatus = '200-299',
  expectJson = null,
  maxBodyBytes = 65536,
  fetchImpl = globalThis.fetch,
}) {
  if (!url || !/^https?:\/\//i.test(String(url))) {
    throw new Error('INVALID_URL: Probe URL must start with http:// or https://');
  }
  const normalizedMethod = String(method || 'GET').toUpperCase();
  if (!['GET', 'HEAD'].includes(normalizedMethod)) {
    throw new Error(`INVALID_METHOD: Only read-only GET or HEAD methods are supported (got ${normalizedMethod})`);
  }
  const safeTimeoutMs = Number(timeoutMs);
  if (!Number.isFinite(safeTimeoutMs) || safeTimeoutMs <= 0) {
    throw new Error('INVALID_TIMEOUT: timeoutMs must be a positive number');
  }
  const safeRetries = Math.max(0, Math.floor(Number(retries) || 0));
  const safeRetryDelayMs = Math.max(0, Number(retryDelayMs) || 0);
  const statusMatches = compileStatusMatcher(expectedStatus);
  const jsonRule = parseJsonExpectation(expectJson);
  if (jsonRule && normalizedMethod === 'HEAD') {
    throw new Error('INVALID_OPTIONS: expectJson cannot be used with HEAD requests');
  }

  const attempts = [];
  const totalTries = safeRetries + 1;

  for (let i = 1; i <= totalTries; i++) {
    const started = Date.now();
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), safeTimeoutMs);

    try {
      const res = await fetchImpl(url, {
        method: normalizedMethod,
        headers,
        redirect: 'follow',
        signal: controller.signal,
      });

      let bodyError = null;
      let matchedJsonValue = undefined;
      const statusOk = statusMatches(res.status);

      if (statusOk && jsonRule) {
        const text = (await res.text()).slice(0, maxBodyBytes);
        let parsed;
        try {
          parsed = JSON.parse(text);
        } catch {
          bodyError = 'NON_JSON_BODY';
        }
        if (!bodyError) {
          const lookup = getNestedValue(parsed, jsonRule.key);
          if (!lookup.found) {
            bodyError = `MISSING_JSON_KEY:${jsonRule.key}`;
          } else if (jsonRule.expected !== null && String(lookup.value) !== jsonRule.expected) {
            bodyError = `JSON_MISMATCH:${jsonRule.key}=${String(lookup.value)} (expected ${jsonRule.expected})`;
          } else {
            matchedJsonValue = lookup.value;
          }
        }
      } else if (res.body && typeof res.body.cancel === 'function') {
        await res.body.cancel().catch(() => {});
      }

      const latencyMs = Date.now() - started;
      clearTimeout(timer);

      const ok = statusOk && !bodyError;
      attempts.push({
        attempt: i,
        status: res.status,
        ok,
        latencyMs,
        error: ok ? null : bodyError || `UNEXPECTED_STATUS_${res.status}`,
      });

      if (ok) {
        return {
          ok: true,
          name: name || url,
          url,
          method: normalizedMethod,
          status: res.status,
          latencyMs,
          jsonCheck: jsonRule ? { key: jsonRule.key, matchedValue: matchedJsonValue } : null,
          headersSent: redactHeaders(headers),
          attempts,
          checkedAt: new Date().toISOString(),
        };
      }
    } catch (err) {
      clearTimeout(timer);
      const isTimeout = err?.name === 'AbortError';
      attempts.push({
        attempt: i,
        status: null,
        ok: false,
        latencyMs: Date.now() - started,
        error: isTimeout ? `TIMEOUT_${safeTimeoutMs}MS` : String(err?.cause?.code || err?.message || err),
      });
    }

    if (i < totalTries && safeRetryDelayMs > 0) {
      await new Promise((resolve) => setTimeout(resolve, safeRetryDelayMs * i));
    }
  }

  const last = attempts[attempts.length - 1];
  return {
    ok: false,
    name: name || url,
    url,
    method: normalizedMethod,
    status: last?.status ?? null,
    latencyMs: last?.latencyMs ?? null,
    error: last?.error ?? 'PROBE_FAILED',
    jsonCheck: jsonRule ? { key: jsonRule.key, matchedValue: null } : null,
    headersSent: redactHeaders(headers),
    attempts,
    checkedAt: new Date().toISOString(),
  };
}

export async function probeTargets(targets, defaults = {}, concurrency = 4) {
  if (!Array.isArray(targets) || targets.length === 0) {
    throw new Error('NO_TARGETS: At least one target URL is required');
  }
  const limit = Math.max(1, Math.min(Number(concurrency) || 4, targets.length));
  const results = new Array(targets.length);
  let cursor = 0;

  async function worker() {
    while (cursor < targets.length) {
      const idx = cursor++;
      const rawTarget = typeof targets[idx] === 'string' ? { url: targets[idx] } : targets[idx];
      results[idx] = await probeEndpoint({ ...defaults, ...rawTarget });
    }
  }

  await Promise.all(Array.from({ length: limit }, () => worker()));
  const passed = results.filter((r) => r.ok).length;
  const failed = results.length - passed;

  return {
    ok: failed === 0,
    total: results.length,
    passed,
    failed,
    checkedAt: new Date().toISOString(),
    results,
  };
}
