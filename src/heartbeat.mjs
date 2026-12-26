/**
 * n8n-doctor — Silent "Green" Failure & Cron Stall Heartbeat Watchdog (Item #6).
 * Verifies that critical scheduled/webhook workflows actually produced a recent successful
 * execution within their SLA window — catches silent trigger stoppage without external SaaS.
 * License: MIT (https://kiribyte.com)
 */

export async function checkHeartbeats({
  baseUrl,
  apiKey,
  workflows,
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
  if (!Array.isArray(workflows) || workflows.length === 0) {
    throw new Error('NO_WORKFLOWS: Provide at least one workflow { id, name, maxSilenceMinutes }');
  }

  const cleanBase = String(baseUrl).replace(/\/+$/, '');
  const results = [];

  for (const wf of workflows) {
    const id = String(wf.id || '').trim();
    const maxSilenceMinutes = Number(wf.maxSilenceMinutes);
    if (!id || !Number.isFinite(maxSilenceMinutes) || maxSilenceMinutes <= 0) {
      throw new Error(`INVALID_WORKFLOW_RULE: Each workflow requires valid id and positive maxSilenceMinutes`);
    }

    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), timeoutMs);
    try {
      const qs = new URLSearchParams({ workflowId: id, status: 'success', limit: '1' });
      const res = await fetchImpl(`${cleanBase}/api/v1/executions?${qs.toString()}`, {
        method: 'GET',
        headers: { Accept: 'application/json', 'X-N8N-API-KEY': apiKey },
        signal: controller.signal,
      });
      const text = await res.text();
      clearTimeout(timer);

      if (!res.ok) {
        results.push({
          ok: false,
          workflowId: id,
          name: wf.name || id,
          maxSilenceMinutes,
          lastSuccessAt: null,
          ageMinutes: null,
          reason: `N8N_API_HTTP_${res.status}`,
        });
        continue;
      }

      const payload = JSON.parse(text);
      const list = Array.isArray(payload?.data) ? payload.data : Array.isArray(payload) ? payload : [];
      if (list.length === 0) {
        results.push({
          ok: false,
          workflowId: id,
          name: wf.name || id,
          maxSilenceMinutes,
          lastSuccessAt: null,
          ageMinutes: null,
          reason: 'NO_SUCCESSFUL_EXECUTION_FOUND',
        });
        continue;
      }

      const latest = list[0];
      const tsStr = latest.stoppedAt || latest.startedAt || latest.createdAt;
      const tsMs = Date.parse(tsStr || '');
      if (!Number.isFinite(tsMs)) {
        results.push({
          ok: false,
          workflowId: id,
          name: wf.name || id,
          maxSilenceMinutes,
          lastSuccessAt: tsStr || null,
          ageMinutes: null,
          reason: 'INVALID_EXECUTION_TIMESTAMP',
        });
        continue;
      }

      const ageMinutes = Number(Math.max(0, (nowMs - tsMs) / 60000).toFixed(1));
      const stale = ageMinutes > maxSilenceMinutes;

      results.push({
        ok: !stale,
        workflowId: id,
        name: wf.name || latest.workflowData?.name || id,
        maxSilenceMinutes,
        lastExecutionId: String(latest.id),
        lastSuccessAt: tsStr,
        ageMinutes,
        reason: stale ? `SILENT_STALL_${ageMinutes}M_EXCEEDS_${maxSilenceMinutes}M` : 'OK',
      });
    } catch (err) {
      clearTimeout(timer);
      results.push({
        ok: false,
        workflowId: id,
        name: wf.name || id,
        maxSilenceMinutes,
        lastSuccessAt: null,
        ageMinutes: null,
        reason: err?.name === 'AbortError' ? `TIMEOUT_${timeoutMs}MS` : String(err?.message || err),
      });
    }
  }

  const failed = results.filter((r) => !r.ok).length;
  return {
    ok: failed === 0,
    baseUrl: cleanBase,
    total: results.length,
    healthy: results.length - failed,
    stalled: failed,
    checkedAt: new Date(nowMs).toISOString(),
    results,
  };
}
