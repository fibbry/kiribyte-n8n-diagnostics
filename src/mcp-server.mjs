/**
 * n8n-doctor — Zero-Dependency Read-Only MCP Server over stdio (Item #9).
 * Implements JSON-RPC 2.0 MCP (initialize, ping, tools/list, tools/call) so Claude Code,
 * Cursor, Antigravity, OpenCode, or any MCP client can safely audit self-hosted n8n instances.
 * Strictly read-only: zero mutations, zero writes, zero secret echo.
 * License: MIT (https://kiribyte.com)
 */
import readline from 'node:readline';
import { probeEndpoint } from './probe.mjs';
import { auditN8nHost } from './doctor.mjs';
import { findZombies } from './zombies.mjs';
import { diagnoseCanary } from './canary.mjs';
import { auditSqlite } from './sqlite-audit.mjs';
import { checkHeartbeats } from './heartbeat.mjs';

export const MCP_TOOLS = [
  {
    name: 'n8n_probe_endpoint',
    description: 'Read-only HTTP & JSON readiness probe for n8n /healthz or webhook endpoints (catches reverse-proxy 200 HTML false positives).',
    inputSchema: {
      type: 'object',
      properties: {
        url: { type: 'string', description: 'Target http(s):// URL' },
        expectJson: { type: 'string', description: 'Optional JSON assertion, e.g. "status=ok"' },
        timeoutMs: { type: 'number', description: 'Timeout per attempt in ms (default 4000)' },
        retries: { type: 'number', description: 'Retry count (default 1)' },
      },
      required: ['url'],
    },
  },
  {
    name: 'n8n_doctor_audit',
    description: 'Read-only audit of self-hosted n8n .env, docker-compose.yml, and host disk space for 12 production landmines (never prints secrets).',
    inputSchema: {
      type: 'object',
      properties: {
        envPath: { type: 'string', description: 'Path to .env file' },
        composePath: { type: 'string', description: 'Path to docker-compose.yml' },
        dataDir: { type: 'string', description: 'Path to n8n data volume directory for disk headroom check' },
      },
    },
  },
  {
    name: 'n8n_find_zombies',
    description: 'Read-only scan of n8n Public API for zombie/stuck running executions and workflow error storms (uses N8N_API_KEY env var).',
    inputSchema: {
      type: 'object',
      properties: {
        baseUrl: { type: 'string', description: 'n8n base URL, e.g. http://127.0.0.1:5678' },
        maxAgeMinutes: { type: 'number', description: 'Minutes before a running execution is flagged as a zombie (default 30)' },
        errorWindowMinutes: { type: 'number', description: 'Lookback window for error storms (default 60)' },
        maxRecentErrors: { type: 'number', description: 'Error threshold per workflow (default 5)' },
      },
      required: ['baseUrl'],
    },
  },
  {
    name: 'n8n_canary_diagnose',
    description: 'Compare public edge URL vs direct local n8n URL to pinpoint Cloudflare/WAF/reverse-proxy blocks vs n8n webhook drops.',
    inputSchema: {
      type: 'object',
      properties: {
        publicUrl: { type: 'string', description: 'Public HTTPS URL behind CDN/reverse proxy' },
        localUrl: { type: 'string', description: 'Direct loopback URL, e.g. http://127.0.0.1:5678/webhook/canary' },
        healthzUrl: { type: 'string', description: 'Optional local /healthz URL' },
        expectJson: { type: 'string', description: 'Optional JSON assertion, e.g. "status=ok"' },
      },
      required: ['publicUrl', 'localUrl'],
    },
  },
  {
    name: 'n8n_sqlite_audit',
    description: 'Read-only audit of n8n SQLite database header, active WAL mode raw-backup risk, bloat, quick_check, and encryption key SHA-256 fingerprint.',
    inputSchema: {
      type: 'object',
      properties: {
        dataDir: { type: 'string', description: 'Path to n8n data directory containing database.sqlite' },
        dbPath: { type: 'string', description: 'Explicit path to database.sqlite' },
      },
    },
  },
  {
    name: 'n8n_heartbeat_check',
    description: 'Read-only check verifying critical workflows executed successfully within their maxSilenceMinutes SLA (catches silent cron stalls).',
    inputSchema: {
      type: 'object',
      properties: {
        baseUrl: { type: 'string', description: 'n8n base URL' },
        workflows: {
          type: 'array',
          description: 'Array of { id, name, maxSilenceMinutes }',
          items: {
            type: 'object',
            properties: {
              id: { type: 'string' },
              name: { type: 'string' },
              maxSilenceMinutes: { type: 'number' },
            },
            required: ['id', 'maxSilenceMinutes'],
          },
        },
      },
      required: ['baseUrl', 'workflows'],
    },
  },
];

export async function handleMcpRequest(req, { env = process.env, fetchImpl = globalThis.fetch } = {}) {
  const { id = null, method, params = {} } = req || {};

  if (method === 'initialize') {
    return {
      jsonrpc: '2.0',
      id,
      result: {
        protocolVersion: params?.protocolVersion || '2024-11-05',
        capabilities: { tools: {} },
        serverInfo: { name: 'n8n-doctor-mcp', version: '1.0.0' },
      },
    };
  }

  if (method === 'notifications/initialized') {
    return null; // Notification: no response
  }

  if (method === 'ping') {
    return { jsonrpc: '2.0', id, result: {} };
  }

  if (method === 'tools/list') {
    return { jsonrpc: '2.0', id, result: { tools: MCP_TOOLS } };
  }

  if (method === 'tools/call') {
    const toolName = params?.name;
    const args = params?.arguments || {};
    try {
      let data;
      switch (toolName) {
        case 'n8n_probe_endpoint':
          data = await probeEndpoint({
            url: args.url,
            expectJson: args.expectJson ?? null,
            timeoutMs: args.timeoutMs ?? 4000,
            retries: args.retries ?? 1,
            fetchImpl,
          });
          break;
        case 'n8n_doctor_audit':
          data = auditN8nHost({
            envPath: args.envPath ?? null,
            composePath: args.composePath ?? null,
            dataDir: args.dataDir ?? null,
          });
          break;
        case 'n8n_find_zombies':
          data = await findZombies({
            baseUrl: args.baseUrl || env.N8N_BASE_URL,
            apiKey: env.N8N_API_KEY,
            maxAgeMinutes: args.maxAgeMinutes ?? 30,
            errorWindowMinutes: args.errorWindowMinutes ?? 60,
            maxRecentErrors: args.maxRecentErrors ?? 5,
            fetchImpl,
          });
          break;
        case 'n8n_canary_diagnose':
          data = await diagnoseCanary({
            publicUrl: args.publicUrl,
            localUrl: args.localUrl,
            healthzUrl: args.healthzUrl ?? null,
            expectJson: args.expectJson ?? null,
            fetchImpl,
          });
          break;
        case 'n8n_sqlite_audit':
          data = auditSqlite({
            dataDir: args.dataDir ?? null,
            dbPath: args.dbPath ?? null,
            envEncryptionKey: env.N8N_ENCRYPTION_KEY ?? null,
          });
          break;
        case 'n8n_heartbeat_check':
          data = await checkHeartbeats({
            baseUrl: args.baseUrl || env.N8N_BASE_URL,
            apiKey: env.N8N_API_KEY,
            workflows: args.workflows,
            fetchImpl,
          });
          break;
        default:
          return {
            jsonrpc: '2.0',
            id,
            error: { code: -32601, message: `Unknown read-only tool: ${toolName}` },
          };
      }

      return {
        jsonrpc: '2.0',
        id,
        result: {
          content: [{ type: 'text', text: JSON.stringify(data, null, 2) }],
          isError: false,
        },
      };
    } catch (err) {
      return {
        jsonrpc: '2.0',
        id,
        result: {
          content: [{ type: 'text', text: `ERROR: ${err.message}` }],
          isError: true,
        },
      };
    }
  }

  return {
    jsonrpc: '2.0',
    id,
    error: { code: -32601, message: `Method not found: ${method}` },
  };
}

export function startMcpStdioServer({ input = process.stdin, output = process.stdout, env = process.env } = {}) {
  const rl = readline.createInterface({ input, crlfDelay: Infinity });
  rl.on('line', async (line) => {
    const trimmed = line.trim();
    if (!trimmed) return;
    let req;
    try {
      req = JSON.parse(trimmed);
    } catch {
      output.write(JSON.stringify({ jsonrpc: '2.0', id: null, error: { code: -32700, message: 'Parse error' } }) + '\n');
      return;
    }
    const resp = await handleMcpRequest(req, { env });
    if (resp) output.write(JSON.stringify(resp) + '\n');
  });
  return rl;
}
