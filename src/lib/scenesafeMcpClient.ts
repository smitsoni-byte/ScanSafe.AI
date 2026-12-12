/**
 * Live JSON-RPC 2.0 MCP client and managed loopback launcher for the real Python
 * `scenesafe-incident-agent` read-only server (`scenesafe-ro`).
 *
 * Security invariants:
 *  - Spawns `python3 -m scenesafe.ro_server` with `shell: false` and static argv only.
 *  - `scenesafe-ro` holds ZERO private signing keys and opens `scenesafe.db` read-only.
 *  - Bearer token lives strictly in server process memory / process.env and is never
 *    returned by any method or serialized to the browser.
 *  - Gracefully degrades to `connected: false` if Python is unavailable in the runtime.
 */
import { spawn, type ChildProcess } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import net from 'node:net';
import {
  isValidIncidentId,
  resolveBackendDir,
  safeResolveUnder,
} from './scenesafeBackendAdapter.ts';
import { isAllowedUpstreamReadOnlyUrl } from './proofBridgeService.ts';

const ED25519_SPKI_PREFIX = Buffer.from('302a300506032b6570032100', 'hex');
const MCP_PROTOCOL_VERSION = '2025-03-26';

export interface McpToolSummary {
  name: string;
  description: string;
  readOnly: boolean;
}

export interface RepoProofSummary {
  present: boolean;
  signatureVerified: boolean;
  commitSha: string;
  generatedUtc: string;
  defaultIncidentId: string;
  pubKeyFingerprint: string;
  checks: Array<{ name: string; verdict: string; durationSec: string }>;
}

export interface LiveMcpStatus {
  connected: boolean;
  managedProcess: boolean;
  endpoint: string;
  protocolVersion: string;
  serverName: string;
  serverVersion: string;
  catalogVerified: boolean;
  tools: McpToolSummary[];
  lastError: string | null;
}

export interface LiveMcpIncidentBundle {
  fetchedAt: string;
  incidentId: string;
  serverName: string;
  protocolVersion: string;
  verifyEvidence: {
    vault_ok: boolean;
    raw_sha256?: string;
    failed_checks?: string[];
  } | null;
  deploys: Array<{
    deployment_id: string;
    prev_deployment_id: string | null;
    ts: number;
    migration_reversible: boolean;
    evidence_id: string;
  }>;
  plans: Array<{
    plan_id: string;
    action_type: string;
    status: string;
    plan_hash8: string;
  }>;
  primaryPlanDetail: {
    plan_id: string;
    action_type: string;
    status: string;
    plan_hash8: string;
    args: Record<string, unknown>;
    counterfactual: string[];
    collateral: Record<string, unknown>;
  } | null;
  canaryStatus: {
    state?: string;
    canary?: Record<string, unknown> | null;
  } | null;
  executiveReport: {
    markdown: string;
    metrics: Record<string, unknown>;
  } | null;
}

function verifyEd25519Raw(pubRaw: Buffer, message: Buffer, sig: Buffer): boolean {
  try {
    const keyObj = crypto.createPublicKey({
      key: Buffer.concat([ED25519_SPKI_PREFIX, pubRaw]),
      format: 'der',
      type: 'spki',
    });
    return crypto.verify(null, message, keyObj, sig);
  } catch {
    return false;
  }
}

/**
 * Cryptographically verifies `PROOF.md` against `PROOF.md.sig` and `PROOF.pub`
 * inside `backend/scenesafe-incident-agent`.
 */
export function verifyRepoProofDocument(backendDir?: string): RepoProofSummary {
  const root = resolveBackendDir(backendDir);
  try {
    const proofPath = safeResolveUnder(root, 'PROOF.md');
    const sigPath = safeResolveUnder(root, 'PROOF.md.sig');
    const pubPath = safeResolveUnder(root, 'PROOF.pub');

    if (!fs.existsSync(proofPath) || !fs.existsSync(sigPath) || !fs.existsSync(pubPath)) {
      return {
        present: false,
        signatureVerified: false,
        commitSha: '',
        generatedUtc: '',
        defaultIncidentId: '',
        pubKeyFingerprint: '',
        checks: [],
      };
    }

    const proofBytes = fs.readFileSync(proofPath);
    const sigBytes = Buffer.from(fs.readFileSync(sigPath, 'utf8').trim(), 'hex');
    const pubBytes = Buffer.from(fs.readFileSync(pubPath, 'utf8').trim(), 'hex');
    const proofDomain = Buffer.from('scenesafe-proof-v1\0', 'utf8');
    let signatureVerified = verifyEd25519Raw(
      pubBytes,
      Buffer.concat([proofDomain, proofBytes]),
      sigBytes
    );
    // Tolerate CRLF checkouts on Windows without modifying cryptographic validation semantics.
    if (!signatureVerified && proofBytes.includes(0x0d)) {
      const lfBytes = Buffer.from(proofBytes.toString('utf8').replace(/\r\n/g, '\n'), 'utf8');
      signatureVerified = verifyEd25519Raw(
        pubBytes,
        Buffer.concat([proofDomain, lfBytes]),
        sigBytes
      );
    }
    const pubKeyFingerprint = crypto
      .createHash('sha256')
      .update(pubBytes)
      .digest('hex')
      .slice(0, 16);

    const text = proofBytes.toString('utf8');
    const commitMatch = text.match(/\*\*Git Commit:\*\*\s*`([a-f0-9]{7,40})`/i);
    const generatedMatch = text.match(/\*\*Generated \(UTC\):\*\*\s*`([^`]+)`/i);
    const incidentMatch = text.match(/\*\*Default S1 Incident:\*\*\s*`([^`]+)`/i);

    const checks: RepoProofSummary['checks'] = [];
    for (const line of text.split('\n')) {
      const m = line.match(/^\|\s*`([^`]+)`\s*\|\s*(PASS|FAIL)\s*\|\s*([0-9.]+)\s*\|/);
      if (m) {
        checks.push({ name: m[1], verdict: m[2], durationSec: m[3] });
      }
    }

    return {
      present: true,
      signatureVerified,
      commitSha: commitMatch?.[1] || '',
      generatedUtc: generatedMatch?.[1] || '',
      defaultIncidentId: incidentMatch?.[1] || '',
      pubKeyFingerprint,
      checks,
    };
  } catch {
    return {
      present: false,
      signatureVerified: false,
      commitSha: '',
      generatedUtc: '',
      defaultIncidentId: '',
      pubKeyFingerprint: '',
      checks: [],
    };
  }
}

function isPortAvailable(port: number): Promise<boolean> {
  return new Promise((resolve) => {
    const server = net.createServer();
    server.once('error', () => resolve(false));
    server.once('listening', () => {
      server.close(() => resolve(true));
    });
    server.listen(port, '127.0.0.1');
  });
}

async function findFreeLoopbackPort(preferredPort: number): Promise<number> {
  for (let offset = 0; offset < 12; offset += 1) {
    const candidate = preferredPort + offset;
    if (await isPortAvailable(candidate)) {
      return candidate;
    }
  }
  return preferredPort;
}

interface JsonRpcResult {
  jsonrpc: string;
  id: number | string | null;
  result?: Record<string, unknown>;
  error?: { code: number; message: string };
}

export class ScenesafeRoMcpManager {
  private readonly backendDir: string;
  private readonly externalUrl: string;
  private readonly preferredPort: number;
  private readonly bearerToken: string;
  private activeUrl: string;
  private managedProcess = false;
  private child: ChildProcess | null = null;
  private startPromise: Promise<boolean> | null = null;
  private rpcSeq = 1;

  private cachedStatus: { at: number; value: LiveMcpStatus } | null = null;
  private bundleCache = new Map<string, { at: number; value: LiveMcpIncidentBundle }>();

  constructor(options?: {
    backendDir?: string;
    externalUrl?: string;
    bearerToken?: string;
    preferredPort?: number;
  }) {
    this.backendDir = resolveBackendDir(options?.backendDir);
    const rawExternal = (options?.externalUrl ?? process.env.SCENESAFE_RO_URL ?? '').trim();
    this.externalUrl =
      rawExternal && isAllowedUpstreamReadOnlyUrl(rawExternal) ? rawExternal : '';
    const envPort = Number(options?.preferredPort ?? process.env.SCENESAFE_RO_PORT ?? 8201);
    this.preferredPort =
      Number.isInteger(envPort) && envPort >= 1024 && envPort <= 65535 ? envPort : 8201;

    const envToken = (options?.bearerToken ?? process.env.SCENESAFE_RO_TOKEN ?? '').trim();
    // Ephemeral in-memory loopback token for the managed child process; never written to disk.
    this.bearerToken = envToken || crypto.randomBytes(32).toString('hex');
    this.activeUrl = this.externalUrl || `http://127.0.0.1:${this.preferredPort}`;
  }

  public getBearerTokenForLeakCheck(): string {
    return this.bearerToken;
  }

  public async ensureStarted(): Promise<boolean> {
    if (this.externalUrl) {
      return this.ping();
    }
    // Never spawn local Python subprocesses inside Vercel / AWS Lambda serverless functions.
    if (process.env.VERCEL || process.env.AWS_LAMBDA_FUNCTION_NAME) {
      return false;
    }
    if (this.child && this.child.exitCode === null) {
      return true;
    }
    if (this.startPromise) {
      return this.startPromise;
    }
    this.startPromise = this.spawnLocalRoServer().finally(() => {
      this.startPromise = null;
    });
    return this.startPromise;
  }

  private async spawnLocalRoServer(): Promise<boolean> {
    try {
      const dbPath = safeResolveUnder(this.backendDir, 'data', 'scenesafe.db');
      if (!fs.existsSync(dbPath)) {
        return false;
      }

      const port = await findFreeLoopbackPort(this.preferredPort);
      this.activeUrl = `http://127.0.0.1:${port}`;

      const childEnv: NodeJS.ProcessEnv = {
        ...process.env,
        PYTHONPATH: this.backendDir,
        SCENESAFE_RO_PORT: String(port),
        SCENESAFE_RO_TOKEN: this.bearerToken,
        PYTHONUNBUFFERED: '1',
      };

      const pythonCmd =
        process.env.SCENESAFE_PYTHON ||
        (process.platform === 'win32' ? 'python' : 'python3');
      const proc = spawn(pythonCmd, ['-m', 'scenesafe.ro_server'], {
        cwd: this.backendDir,
        env: childEnv,
        shell: false,
        stdio: ['ignore', 'pipe', 'pipe'],
      });

      this.child = proc;
      this.managedProcess = true;

      proc.on('exit', () => {
        if (this.child === proc) {
          this.child = null;
          this.cachedStatus = null;
        }
      });

      proc.on('error', () => {
        if (this.child === proc) {
          this.child = null;
          this.managedProcess = false;
        }
      });

      // Wait up to 3.5 seconds for scenesafe-ro HTTP server to answer MCP ping
      const deadline = Date.now() + 3500;
      while (Date.now() < deadline) {
        if (!this.child || this.child.exitCode !== null) {
          return false;
        }
        if (await this.ping()) {
          return true;
        }
        await new Promise((r) => setTimeout(r, 150));
      }
      return false;
    } catch {
      this.child = null;
      this.managedProcess = false;
      return false;
    }
  }

  public stop(): void {
    if (this.child && this.child.exitCode === null) {
      try {
        this.child.kill('SIGTERM');
      } catch {
        // ignore cleanup error
      }
    }
    this.child = null;
    this.cachedStatus = null;
    this.bundleCache.clear();
  }

  private async rpcCall(
    method: string,
    params: Record<string, unknown> = {},
    timeoutMs = 2500
  ): Promise<JsonRpcResult | null> {
    if (!isAllowedUpstreamReadOnlyUrl(this.activeUrl)) {
      return null;
    }
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), timeoutMs);
    try {
      const target = new URL('/mcp', this.activeUrl);
      const headers: Record<string, string> = {
        'Content-Type': 'application/json',
        Accept: 'application/json',
        Authorization: `Bearer ${this.bearerToken}`,
      };
      if (method !== 'initialize') {
        headers['MCP-Protocol-Version'] = MCP_PROTOCOL_VERSION;
      }
      const id = this.rpcSeq++;
      const res = await fetch(target.toString(), {
        method: 'POST',
        headers,
        body: JSON.stringify({ jsonrpc: '2.0', id, method, params }),
        signal: controller.signal,
      });
      if (!res.ok) {
        return null;
      }
      return (await res.json()) as JsonRpcResult;
    } catch {
      return null;
    } finally {
      clearTimeout(timer);
    }
  }

  public async ping(): Promise<boolean> {
    const resp = await this.rpcCall('ping', {}, 1200);
    return Boolean(resp && resp.result && !resp.error);
  }

  private async callReadOnlyTool<T>(
    toolName: string,
    args: Record<string, unknown>
  ): Promise<T | null> {
    const resp = await this.rpcCall('tools/call', {
      name: toolName,
      arguments: args,
    });
    if (!resp || resp.error || !resp.result) {
      return null;
    }
    const content = resp.result.content as
      | Array<{ type?: string; text?: string }>
      | undefined;
    const text = content?.[0]?.text;
    if (!text) return null;
    try {
      return JSON.parse(text) as T;
    } catch {
      return null;
    }
  }

  public async getLiveStatus(forceRefresh = false): Promise<LiveMcpStatus> {
    const now = Date.now();
    if (!forceRefresh && this.cachedStatus && now - this.cachedStatus.at < 5000) {
      return this.cachedStatus.value;
    }

    const ready = await this.ensureStarted();
    if (!ready) {
      const offline: LiveMcpStatus = {
        connected: false,
        managedProcess: this.managedProcess,
        endpoint: this.activeUrl,
        protocolVersion: MCP_PROTOCOL_VERSION,
        serverName: 'scenesafe-ro',
        serverVersion: 'offline',
        catalogVerified: false,
        tools: [],
        lastError: 'scenesafe-ro Python MCP server unavailable in current runtime',
      };
      this.cachedStatus = { at: now, value: offline };
      return offline;
    }

    const initResp = await this.rpcCall('initialize', {
      protocolVersion: MCP_PROTOCOL_VERSION,
      capabilities: {},
      clientInfo: { name: 'scenesafe-web-bridge', version: '1.0.0' },
    });
    const listResp = await this.rpcCall('tools/list', {});

    const initResult = initResp?.result as
      | {
          protocolVersion?: string;
          serverInfo?: { name?: string; version?: string };
        }
      | undefined;
    const rawTools = (listResp?.result?.tools as
      | Array<{
          name: string;
          description?: string;
          annotations?: { readOnlyHint?: boolean };
        }>
      | undefined) || [];

    const catalogVerified = Boolean(listResp && !listResp.error && rawTools.length > 0);
    const status: LiveMcpStatus = {
      connected: Boolean(initResult && !initResp?.error),
      managedProcess: this.managedProcess,
      endpoint: this.activeUrl,
      protocolVersion: initResult?.protocolVersion || MCP_PROTOCOL_VERSION,
      serverName: initResult?.serverInfo?.name || 'scenesafe-ro',
      serverVersion: initResult?.serverInfo?.version || '1.0.0',
      catalogVerified,
      tools: rawTools.map((t) => ({
        name: t.name,
        description: t.description || '',
        readOnly: t.annotations?.readOnlyHint !== false,
      })),
      lastError: listResp?.error?.message || null,
    };

    this.cachedStatus = { at: now, value: status };
    return status;
  }

  public async fetchIncidentMcpBundle(
    incidentId: string
  ): Promise<LiveMcpIncidentBundle | null> {
    if (!isValidIncidentId(incidentId)) {
      return null;
    }

    const now = Date.now();
    const cached = this.bundleCache.get(incidentId);
    if (cached && now - cached.at < 8000) {
      return cached.value;
    }

    const status = await this.getLiveStatus();
    if (!status.connected) {
      return null;
    }

    const [verifyRes, deployRes, plansRes, canaryRes, reportRes] = await Promise.all([
      this.callReadOnlyTool<{
        ok?: boolean;
        vault_ok?: boolean;
        raw_sha256?: string;
        failed_checks?: string[];
      }>('verify_evidence', { incident_id: incidentId }),
      this.callReadOnlyTool<{
        ok?: boolean;
        deploys?: LiveMcpIncidentBundle['deploys'];
      }>('get_deploy_history', { incident_id: incidentId }),
      this.callReadOnlyTool<{
        ok?: boolean;
        plans?: LiveMcpIncidentBundle['plans'];
      }>('list_plans', { incident_id: incidentId }),
      this.callReadOnlyTool<{
        ok?: boolean;
        state?: string;
        canary?: Record<string, unknown> | null;
      }>('get_canary_status', { incident_id: incidentId }),
      this.callReadOnlyTool<{
        ok?: boolean;
        report?: Record<string, unknown>;
        markdown?: string;
      }>('get_report', { incident_id: incidentId }),
    ]);

    const plans = plansRes?.ok && Array.isArray(plansRes.plans) ? plansRes.plans : [];
    let primaryPlanDetail: LiveMcpIncidentBundle['primaryPlanDetail'] = null;
    if (plans.length > 0 && /^plan_[a-z0-9_]{3,48}$/.test(plans[0].plan_id)) {
      const detail = await this.callReadOnlyTool<
        { ok?: boolean } & NonNullable<LiveMcpIncidentBundle['primaryPlanDetail']>
      >('get_plan', { plan_id: plans[0].plan_id });
      if (detail && detail.ok) {
        primaryPlanDetail = {
          plan_id: detail.plan_id,
          action_type: detail.action_type,
          status: detail.status,
          plan_hash8: detail.plan_hash8,
          args: detail.args || {},
          counterfactual: Array.isArray(detail.counterfactual) ? detail.counterfactual : [],
          collateral: detail.collateral || {},
        };
      }
    }

    const bundle: LiveMcpIncidentBundle = {
      fetchedAt: new Date().toISOString(),
      incidentId,
      serverName: status.serverName,
      protocolVersion: status.protocolVersion,
      verifyEvidence: verifyRes?.ok
        ? {
            vault_ok: Boolean(verifyRes.vault_ok),
            raw_sha256: verifyRes.raw_sha256,
            failed_checks: verifyRes.failed_checks || [],
          }
        : null,
      deploys: deployRes?.ok && Array.isArray(deployRes.deploys) ? deployRes.deploys : [],
      plans,
      primaryPlanDetail,
      canaryStatus: canaryRes?.ok
        ? { state: canaryRes.state, canary: canaryRes.canary ?? null }
        : null,
      executiveReport:
        reportRes?.ok && typeof reportRes.markdown === 'string'
          ? {
              markdown: reportRes.markdown,
              metrics: reportRes.report || {},
            }
          : null,
    };

    this.bundleCache.set(incidentId, { at: now, value: bundle });
    return bundle;
  }
}
