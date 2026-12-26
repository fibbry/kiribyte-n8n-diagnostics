/**
 * n8n-doctor — End-to-End Canary Probe & Reverse-Proxy/Cloudflare Blame Pinpointer (Item #3).
 * Compares public URL vs direct local URL (+ optional /healthz) to separate Cloudflare/WAF/proxy
 * blocks from n8n internal webhook unregistration or container hangs.
 * License: MIT (https://kiribyte.com)
 */
import { getNestedValue, parseJsonExpectation, redactHeaders } from './probe.mjs';

async function runSingleCanaryFetch({ url, method = 'GET', headers = {}, timeoutMs = 5000, expectJson = null, fetchImpl = globalThis.fetch }) {
  const started = Date.now();
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  const jsonRule = parseJsonExpectation(expectJson);

  try {
    const res = await fetchImpl(url, {
      method,
      headers,
      redirect: 'follow',
      signal: controller.signal,
    });
    const text = (await res.text()).slice(0, 16384);
    const latencyMs = Date.now() - started;
    clearTimeout(timer);

    const serverHeader = res.headers?.get ? res.headers.get('server') || '' : '';
    const cfRay = res.headers?.get ? res.headers.get('cf-ray') || '' : '';
    const contentType = res.headers?.get ? res.headers.get('content-type') || '' : '';
    const isCloudflare = Boolean(cfRay) || /cloudflare/i.test(serverHeader);
    const looksHtml = /text\/html/i.test(contentType) || /^\s*<!doctype html|^\s*<html/i.test(text);
    const webhookNotRegistered = res.status === 404 && /not registered|webhook/i.test(text);

    let jsonOk = true;
    let bodyError = null;
    if (res.status >= 200 && res.status <= 299 && jsonRule) {
      try {
        const parsed = JSON.parse(text);
        const lookup = getNestedValue(parsed, jsonRule.key);
        if (!lookup.found) {
          jsonOk = false;
          bodyError = `MISSING_JSON_KEY:${jsonRule.key}`;
        } else if (jsonRule.expected !== null && String(lookup.value) !== jsonRule.expected) {
          jsonOk = false;
          bodyError = `JSON_MISMATCH:${jsonRule.key}=${String(lookup.value)}`;
        }
      } catch {
        jsonOk = false;
        bodyError = looksHtml ? 'HTML_INTERCEPT_INSTEAD_OF_JSON' : 'NON_JSON_BODY';
      }
    }

    const ok = res.status >= 200 && res.status <= 299 && jsonOk;
    return {
      ok,
      url,
      status: res.status,
      latencyMs,
      contentType: contentType || null,
      isCloudflare,
      looksHtml,
      webhookNotRegistered,
      error: ok ? null : bodyError || `HTTP_${res.status}`,
    };
  } catch (err) {
    clearTimeout(timer);
    return {
      ok: false,
      url,
      status: null,
      latencyMs: Date.now() - started,
      contentType: null,
      isCloudflare: false,
      looksHtml: false,
      webhookNotRegistered: false,
      error: err?.name === 'AbortError' ? `TIMEOUT_${timeoutMs}MS` : String(err?.cause?.code || err?.message || err),
    };
  }
}

export async function diagnoseCanary({
  publicUrl,
  localUrl,
  healthzUrl = null,
  headers = {},
  expectJson = null,
  timeoutMs = 5000,
  fetchImpl = globalThis.fetch,
}) {
  if (!publicUrl || !/^https?:\/\//i.test(String(publicUrl))) {
    throw new Error('INVALID_PUBLIC_URL: Provide --public-url http(s)://...');
  }
  if (!localUrl || !/^https?:\/\//i.test(String(localUrl))) {
    throw new Error('INVALID_LOCAL_URL: Provide --local-url http://127.0.0.1:5678/...');
  }

  const [publicRes, localRes, healthzRes] = await Promise.all([
    runSingleCanaryFetch({ url: publicUrl, headers, expectJson, timeoutMs, fetchImpl }),
    runSingleCanaryFetch({ url: localUrl, headers, expectJson, timeoutMs, fetchImpl }),
    healthzUrl ? runSingleCanaryFetch({ url: healthzUrl, expectJson: 'status=ok', timeoutMs, fetchImpl }) : Promise.resolve(null),
  ]);

  let diagnosis = 'HEALTHY';
  let explanation = 'Both public edge and direct local n8n canary checks succeeded.';
  let recommendedAction = 'No action required.';

  if (publicRes.ok && localRes.ok) {
    diagnosis = 'HEALTHY';
  } else if (localRes.ok && !publicRes.ok) {
    diagnosis = 'EDGE_OR_PROXY_BLOCKED';
    if (publicRes.isCloudflare && publicRes.status === 403) {
      explanation = 'Direct local n8n succeeded (200), but Cloudflare returned 403 Forbidden on the public URL (likely Bot Fight Mode or WAF blocking automated requests).';
      recommendedAction = 'Add a Cloudflare WAF skip rule for your webhook path or inspect Cloudflare Security Events.';
    } else if (publicRes.looksHtml) {
      explanation = `Direct local n8n succeeded, but the public URL returned an HTML page (HTTP ${publicRes.status}) instead of JSON (likely reverse proxy auth gate or error page).`;
      recommendedAction = 'Check Nginx/Caddy/Traefik/Cloudflare Access routing rules for this webhook path.';
    } else {
      explanation = `Direct local n8n succeeded (${localRes.status}), while public URL failed (${publicRes.error}). The issue is in DNS, TLS, CDN, or reverse proxy — not n8n.`;
      recommendedAction = 'Inspect reverse proxy upstream target, TLS certificate, and firewall rules.';
    }
  } else if (!localRes.ok && localRes.webhookNotRegistered && (!healthzRes || healthzRes.ok)) {
    diagnosis = 'N8N_WEBHOOK_UNREGISTERED';
    explanation = 'n8n /healthz is up, but direct local webhook returned 404 (unregistered). This matches the known n8n webhook registration drift issue.';
    recommendedAction = 'Verify the workflow is Active and WEBHOOK_URL is pinned; toggle the workflow off/on or restart n8n cleanly.';
  } else if (!localRes.ok && !publicRes.ok) {
    diagnosis = 'N8N_LOCAL_FAILURE';
    explanation = `Direct local n8n probe failed (${localRes.error}) alongside public probe (${publicRes.error}). n8n itself is down, hung, or returning invalid responses.`;
    recommendedAction = 'Inspect container logs, run n8n-doctor zombies and n8n-doctor sqlite-audit.';
  } else {
    diagnosis = 'LOCAL_MISMATCH_PUBLIC_OK';
    explanation = 'Public URL passed while local URL failed — verify --local-url host/port/path matches your container loopback port.';
    recommendedAction = 'Check --local-url configuration.';
  }

  return {
    ok: diagnosis === 'HEALTHY',
    diagnosis,
    explanation,
    recommendedAction,
    headersSent: redactHeaders(headers),
    publicProbe: publicRes,
    localProbe: localRes,
    healthzProbe: healthzRes,
    checkedAt: new Date().toISOString(),
  };
}
