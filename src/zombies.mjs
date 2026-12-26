/**
 * n8n-doctor — Zombie / Stuck Execution & Error-Storm Hunter (Item #2).
 * Targets real n8n issues (#38396, #33484, #37581) where /healthz stays 200 while runs hang forever.
 * Strictly read-only Public API calls; API key is never logged or returned.
 * License: MIT (https://kiribyte.com)
 */

async function fetchJsonReadonly(url, apiKey, timeoutMs, fetchImpl) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const res = await fetchImpl(url, {
      method: 'GET',
      headers: {
        Accept: 'application/json',
        'X-N8N-API-KEY': apiKey,
      },
      signal: controller.signal,
    });
    const text = await res.text();
    if (!res.ok) {
      throw new Error(`N8N_API_HTTP_${res.status}: ${text.slice(0, 160)}`);
    }
    return JSON.parse(text);
  } catch (err) {
    if (err?.name === 'AbortError') throw new Error(`N8N_API_TIMEOUT_${timeoutMs}MS`);
    throw err;
  } finally {
    clearTimeout(timer);
  }
}

export async function findZombies({
  baseUrl,
  apiKey,
  maxAgeMinutes = 30,
  errorWindowMinutes = 60,
  maxRecentErrors = 5,
  limit = 100,
  timeoutMs = 8000,
  nowMs = Date.now(),
  fetchImpl = globalThis.fetch,
}) {
  if (!baseUrl || !/^https?:\/\//i.test(String(baseUrl))) {
    throw new Error('INVALID_BASE_URL: Provide --base-url http(s)://...');
  }
  if (!apiKey || !String(apiKey).trim()) {
    throw new Error('MISSING_API_KEY: Provide --api-key or set N8N_API_KEY in environment');
  }

  const cleanBase = String(baseUrl).replace(/\/+$/, '');
  const safeLimit = Math.min(250, Math.max(1, Number(limit) || 100));

  const [runningPayload, errorPayload] = await Promise.all([
    fetchJsonReadonly(`${cleanBase}/api/v1/executions?status=running&limit=${safeLimit}`, apiKey, timeoutMs, fetchImpl),
    fetchJsonReadonly(`${cleanBase}/api/v1/executions?status=error&limit=${safeLimit}`, apiKey, timeoutMs, fetchImpl),
  ]);

  const runningList = Array.isArray(runningPayload?.data) ? runningPayload.data : Array.isArray(runningPayload) ? runningPayload : [];
  const errorList = Array.isArray(errorPayload?.data) ? errorPayload.data : Array.isArray(errorPayload) ? errorPayload : [];

  const zombies = [];
  for (const exec of runningList) {
    const startedMs = Date.parse(exec.startedAt || exec.createdAt || '');
    if (!Number.isFinite(startedMs)) continue;
    const ageMinutes = Number(((nowMs - startedMs) / 60000).toFixed(1));
    if (ageMinutes >= maxAgeMinutes) {
      zombies.push({
        executionId: String(exec.id),
        workflowId: String(exec.workflowId || 'unknown'),
        workflowName: exec.workflowData?.name || null,
        status: exec.status || 'running',
        startedAt: exec.startedAt || exec.createdAt,
        ageMinutes,
        mode: exec.mode || null,
      });
    }
  }
  zombies.sort((a, b) => b.ageMinutes - a.ageMinutes);

  const errorCutoffMs = nowMs - errorWindowMinutes * 60000;
  const errorsByWorkflow = new Map();
  for (const exec of errorList) {
    const ts = Date.parse(exec.stoppedAt || exec.startedAt || exec.createdAt || '');
    if (!Number.isFinite(ts) || ts < errorCutoffMs) continue;
    const wfId = String(exec.workflowId || 'unknown');
    const prev = errorsByWorkflow.get(wfId) || {
      workflowId: wfId,
      workflowName: exec.workflowData?.name || null,
      errorCount: 0,
      latestErrorAt: null,
      sampleExecutionIds: [],
    };
    prev.errorCount += 1;
    const iso = exec.stoppedAt || exec.startedAt || exec.createdAt;
    if (!prev.latestErrorAt || Date.parse(iso) > Date.parse(prev.latestErrorAt)) {
      prev.latestErrorAt = iso;
    }
    if (prev.sampleExecutionIds.length < 5) prev.sampleExecutionIds.push(String(exec.id));
    errorsByWorkflow.set(wfId, prev);
  }

  const errorStorms = [...errorsByWorkflow.values()]
    .filter((entry) => entry.errorCount >= maxRecentErrors)
    .sort((a, b) => b.errorCount - a.errorCount);

  return {
    ok: zombies.length === 0 && errorStorms.length === 0,
    baseUrl: cleanBase,
    checkedAt: new Date(nowMs).toISOString(),
    thresholds: { maxAgeMinutes, errorWindowMinutes, maxRecentErrors },
    runningInspected: runningList.length,
    zombieCount: zombies.length,
    zombies,
    errorStormCount: errorStorms.length,
    errorStorms,
  };
}
