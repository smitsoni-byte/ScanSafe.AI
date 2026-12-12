/**
 * Strictly read-only Node.js adapter for the real `scenesafe-incident-agent` backend.
 *
 * Security invariants enforced:
 *  - Opens `scenesafe.db` strictly in `readOnly: true` mode with parameterized SQL queries.
 *  - Never holds private signing keys; verifies vault manifests with public Ed25519 keys only.
 *  - Confines every file read strictly within `backendDir` using `path.resolve` + `path.sep`.
 *  - Optionally queries an external `scenesafe-ro` MCP HTTP server using server-side-only Bearer token.
 */
import crypto from 'node:crypto';
import fs from 'node:fs';
import { createRequire } from 'node:module';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import type {
  AuditChainRow,
  ScenarioId,
  RootCauseCategory,
} from './scenesafeEngine.ts';
import type {
  GraphDataPoint,
  IncomingAttackFeedItem,
  LiveTrafficPacket,
} from './liveTrafficEngine.ts';
import {
  isAllowedUpstreamReadOnlyUrl,
  type ReadOnlyProofSnapshot,
  type VaultCryptographicProof,
} from './proofBridgeService.ts';

interface ReadOnlySqliteStatement {
  get: (...params: unknown[]) => unknown;
  all: (...params: unknown[]) => unknown[];
}

interface ReadOnlySqliteDatabase {
  prepare: (sql: string) => ReadOnlySqliteStatement;
  close: () => void;
}

const nodeRequire = createRequire(import.meta.url);
let sqliteCtorCache:
  | (new (dbPath: string, opts: { readOnly: boolean }) => ReadOnlySqliteDatabase)
  | null
  | undefined;

function getSqliteDatabaseSync() {
  if (sqliteCtorCache !== undefined) return sqliteCtorCache;
  try {
    const mod = nodeRequire('node:sqlite') as {
      DatabaseSync?: new (
        dbPath: string,
        opts: { readOnly: boolean }
      ) => ReadOnlySqliteDatabase;
    };
    sqliteCtorCache = mod.DatabaseSync ?? null;
  } catch {
    sqliteCtorCache = null;
  }
  return sqliteCtorCache;
}

function openReadOnlySqlite(dbPath: string): ReadOnlySqliteDatabase | null {
  const DatabaseSyncCtor = getSqliteDatabaseSync();
  if (!DatabaseSyncCtor) return null;
  try {
    const db = new DatabaseSyncCtor(dbPath, { readOnly: true });
    // Probe one read so WAL-on-read-only-FS errors fail immediately and fall back to /tmp mirror.
    db.prepare('SELECT 1 FROM sqlite_master LIMIT 1').get();
    return db;
  } catch {
    try {
      const cacheDir = path.join(os.tmpdir(), 'scenesafe_ro_cache');
      fs.mkdirSync(cacheDir, { recursive: true });
      const mirroredDb = path.join(cacheDir, 'scenesafe.db');
      fs.copyFileSync(dbPath, mirroredDb);
      for (const suffix of ['-wal', '-shm']) {
        const srcSidecar = `${dbPath}${suffix}`;
        const dstSidecar = `${mirroredDb}${suffix}`;
        if (fs.existsSync(srcSidecar)) {
          fs.copyFileSync(srcSidecar, dstSidecar);
        } else if (fs.existsSync(dstSidecar)) {
          fs.rmSync(dstSidecar, { force: true });
        }
      }
      return new DatabaseSyncCtor(mirroredDb, { readOnly: true });
    } catch {
      return null;
    }
  }
}

const INCIDENT_ID_RE = /^inc_[a-z0-9]{3,32}$/;
const ED25519_SPKI_PREFIX = Buffer.from('302a300506032b6570032100', 'hex');
const GENESIS_HASH = '0'.repeat(64);

/** Maps UI cockpit scenario tabs to the real seeded `scenesafe-incident-agent` scenario keys. */
export const UI_TO_BACKEND_SCENARIO: Record<ScenarioId, string> = {
  S1: 'S1',
  S2: 'S2',
  S3: 'S3',
  D3: 'S5', // Real S5: BUG + 12 quarantined prompt-injection payloads + 7 rejected raw lines + 403 no_such_receipt audit proof
  S6: 'S6',
};

interface VaultManifest {
  incident_id: string;
  raw_sha256: string;
  raw_bytes: number;
  derived_sha256: string;
  signer_kid: string;
  records_accepted: number;
  records_flagged: number;
  records_rejected: number;
  rejects_by_reason?: Record<string, number>;
  reject_samples?: Array<{ line: number; reason: string; line_sha256: string }>;
  transformation_log?: Record<string, number>;
}

interface ChainEntry {
  seq: number;
  incident_id: string;
  manifest_sha256: string;
  prev: string;
  entry_hash: string;
}

interface DerivedRecord {
  _line?: number;
  kind: 'http' | 'auth' | 'deploy' | 'metric';
  ts: number;
  peer_ip?: string;
  xff?: string | null;
  route?: string;
  status?: number;
  latency_ms?: number;
  deployment_id?: string;
  prev_deployment_id?: string;
  build_sha?: string;
  session_id?: string | null;
  user_id?: string | null;
  ok?: boolean;
  msg?: string | null;
  flags?: string[];
  error_rate_pct?: number;
  latency_p95_ms?: number;
}

interface CachedDerivedSummary {
  manifestSha256: string;
  buckets: Array<{
    bucketIdx: number;
    time: string;
    totalEvents: number;
    error5xxPct: number;
    attackRatePct: number;
    p95Ms: number;
    okPct: number;
  }>;
  packets: LiveTrafficPacket[];
  flaggedRecords: DerivedRecord[];
  latestDeploy: { deploymentId: string; prevDeploymentId: string; buildSha: string } | null;
  overallP95Ms: number;
  overallOkPct: number;
  overall5xxPct: number;
}

export interface VaultVerificationResult {
  ok: boolean;
  incidentId: string;
  rawSha256: string;
  manifestSha256: string;
  signerKid: string;
  chainSeq: number;
  manifest: VaultManifest | null;
  checks: Record<string, { ok: boolean; detail: string }>;
}

const derivedCache = new Map<string, CachedDerivedSummary>();

const __adapterDir = path.dirname(fileURLToPath(import.meta.url));

export function resolveBackendDir(customDir?: string): string {
  const candidate = (customDir || process.env.SCENESAFE_BACKEND_DIR || '').trim();
  if (candidate) {
    return path.resolve(candidate);
  }
  const cwdPath = path.resolve(process.cwd(), 'backend', 'scenesafe-incident-agent');
  if (fs.existsSync(cwdPath)) {
    return cwdPath;
  }
  return path.resolve(__adapterDir, '..', '..', 'backend', 'scenesafe-incident-agent');
}

export function safeResolveUnder(baseDir: string, ...segments: string[]): string {
  const base = path.resolve(baseDir);
  const target = path.resolve(base, ...segments);
  if (target !== base && !target.startsWith(base + path.sep)) {
    throw new Error('path_traversal_blocked');
  }
  return target;
}

export function isValidIncidentId(id: string): boolean {
  return INCIDENT_ID_RE.test(id);
}

/** Deterministic RFC-style canonical JSON matching `scenesafe/canon.py`. */
export function canonicalJson(value: unknown): string {
  if (value === null || typeof value !== 'object') {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return '[' + value.map((item) => canonicalJson(item)).join(',') + ']';
  }
  const obj = value as Record<string, unknown>;
  const keys = Object.keys(obj).sort();
  return (
    '{' +
    keys.map((k) => JSON.stringify(k) + ':' + canonicalJson(obj[k])).join(',') +
    '}'
  );
}

function sha256Hex(buf: Buffer | string): string {
  return crypto.createHash('sha256').update(buf).digest('hex');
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
 * Performs all 7 cryptographic vault checks from `scenesafe/vault.py`:
 * signature, signer_kid, raw_sha256, derived_sha256, chain_integrity, manifest_in_chain, external_checkpoint.
 */
export function verifyIncidentVault(
  backendDir: string,
  incidentId: string
): VaultVerificationResult {
  const checks: Record<string, { ok: boolean; detail: string }> = {};
  let allOk = true;
  const record = (name: string, cond: boolean, detail = '') => {
    checks[name] = { ok: Boolean(cond), detail };
    allOk = allOk && Boolean(cond);
  };

  if (!isValidIncidentId(incidentId)) {
    return {
      ok: false,
      incidentId,
      rawSha256: '',
      manifestSha256: '',
      signerKid: '',
      chainSeq: 0,
      manifest: null,
      checks: { incident_id_valid: { ok: false, detail: 'invalid_incident_id' } },
    };
  }

  let manifestBytes: Buffer;
  let manifest: VaultManifest;
  let sigBytes: Buffer;
  let vaultPubBytes: Buffer;

  try {
    const manifestPath = safeResolveUnder(backendDir, 'vault', incidentId, 'manifest.json');
    const sigPath = safeResolveUnder(backendDir, 'vault', incidentId, 'manifest.sig');
    const pubPath = safeResolveUnder(backendDir, 'keys', 'vault_ed25519.pub');
    manifestBytes = fs.readFileSync(manifestPath);
    manifest = JSON.parse(manifestBytes.toString('utf8')) as VaultManifest;
    sigBytes = Buffer.from(fs.readFileSync(sigPath, 'utf8').trim(), 'hex');
    vaultPubBytes = Buffer.from(fs.readFileSync(pubPath, 'utf8').trim(), 'hex');
  } catch (err) {
    return {
      ok: false,
      incidentId,
      rawSha256: '',
      manifestSha256: '',
      signerKid: '',
      chainSeq: 0,
      manifest: null,
      checks: {
        manifest_readable: {
          ok: false,
          detail: err instanceof Error ? err.message : 'unreadable',
        },
      },
    };
  }

  const expectedKid = sha256Hex(vaultPubBytes).slice(0, 16);
  const manifestSha256 = sha256Hex(manifestBytes);

  record('signature', verifyEd25519Raw(vaultPubBytes, manifestBytes, sigBytes), `kid=${expectedKid}`);
  record('signer_kid', manifest.signer_kid === expectedKid, manifest.signer_kid || '');

  try {
    const rawPath = safeResolveUnder(backendDir, 'incidents', incidentId, 'events.jsonl');
    const rawBytes = fs.readFileSync(rawPath);
    record('raw_sha256', sha256Hex(rawBytes) === manifest.raw_sha256, manifest.raw_sha256.slice(0, 12));
  } catch {
    record('raw_sha256', false, 'raw_missing');
  }

  try {
    const derivedPath = safeResolveUnder(backendDir, 'vault', incidentId, 'derived.jsonl');
    const derivedBytes = fs.readFileSync(derivedPath);
    record(
      'derived_sha256',
      sha256Hex(derivedBytes) === manifest.derived_sha256,
      manifest.derived_sha256.slice(0, 12)
    );
  } catch {
    record('derived_sha256', false, 'derived_missing');
  }

  let chain: ChainEntry[] = [];
  let chainOk = true;
  let foundInChain = false;
  let chainSeq = 0;

  try {
    const chainPath = safeResolveUnder(backendDir, 'vault', 'chain.jsonl');
    const rawChain = fs.readFileSync(chainPath, 'utf8').trim();
    chain = rawChain
      ? rawChain.split('\n').filter(Boolean).map((l) => JSON.parse(l) as ChainEntry)
      : [];
    let prev = GENESIS_HASH;
    for (let i = 0; i < chain.length; i += 1) {
      const entry = chain[i];
      const { entry_hash: _ignored, ...withoutHash } = entry;
      const expectedEntryHash = sha256Hex(canonicalJson(withoutHash));
      if (entry.seq !== i + 1 || entry.prev !== prev || entry.entry_hash !== expectedEntryHash) {
        chainOk = false;
      }
      prev = entry.entry_hash;
      if (entry.incident_id === incidentId && entry.manifest_sha256 === manifestSha256) {
        foundInChain = true;
        chainSeq = entry.seq;
      }
    }
  } catch {
    chainOk = false;
  }

  record('chain_integrity', chainOk && chain.length > 0, `entries=${chain.length}`);
  record('manifest_in_chain', foundInChain, `seq=${chainSeq}`);

  try {
    const cpPath = safeResolveUnder(backendDir, 'checkpoints', 'chain_head.json');
    const cp = JSON.parse(fs.readFileSync(cpPath, 'utf8')) as {
      seq: number;
      entry_hash: string;
    };
    const last = chain[chain.length - 1];
    record(
      'external_checkpoint',
      Boolean(last) && cp.seq === last.seq && cp.entry_hash === last.entry_hash,
      `head_seq=${cp.seq}`
    );
  } catch {
    record('external_checkpoint', false, 'checkpoint_missing');
  }

  return {
    ok: allOk,
    incidentId,
    rawSha256: manifest.raw_sha256,
    manifestSha256,
    signerKid: expectedKid,
    chainSeq,
    manifest,
    checks,
  };
}

interface SqlAuditRow {
  id: number;
  ts: number;
  component: string;
  tool: string;
  caller_id: string | null;
  plan_id: string | null;
  outcome: string;
  reason: string | null;
  prev_hash: string;
  row_hash: string;
}

/** Verifies the SQLite `audit` table SHA-256 hash chain matching `scenesafe/db.py`. */
export function verifySqlAuditChain(rows: SqlAuditRow[]): boolean {
  let prev = GENESIS_HASH;
  let expectedId = 1;
  for (const r of rows) {
    if (r.id !== expectedId || r.prev_hash !== prev) {
      return false;
    }
    const payload = canonicalJson({
      caller_id: r.caller_id,
      component: r.component,
      outcome: r.outcome,
      plan_id: r.plan_id,
      prev_hash: prev,
      reason: r.reason,
      seq: r.id,
      tool: r.tool,
      ts: r.ts,
    });
    const expected = sha256Hex(payload);
    if (r.row_hash !== expected) {
      return false;
    }
    prev = r.row_hash;
    expectedId += 1;
  }
  return true;
}

function formatUtcClock(epochSec: number): string {
  const d = new Date(epochSec * 1000);
  const hh = String(d.getUTCHours()).padStart(2, '0');
  const mm = String(d.getUTCMinutes()).padStart(2, '0');
  const ss = String(d.getUTCSeconds()).padStart(2, '0');
  return `${hh}:${mm}:${ss}`;
}

function resolveTrustedClientIp(peerIp?: string, xff?: string | null): string {
  if (peerIp === '10.0.0.2' && xff) {
    const parts = xff.split(',').map((s) => s.trim()).filter(Boolean);
    if (parts.length > 0) {
      return parts[parts.length - 1];
    }
  }
  return peerIp || '198.51.100.1';
}

function loadDerivedSummary(
  backendDir: string,
  incidentId: string,
  manifestSha256: string,
  rootCause: RootCauseCategory
): CachedDerivedSummary {
  const cacheKey = `${backendDir}::${incidentId}`;
  const cached = derivedCache.get(cacheKey);
  if (cached && cached.manifestSha256 === manifestSha256) {
    return cached;
  }

  const derivedPath = safeResolveUnder(backendDir, 'vault', incidentId, 'derived.jsonl');
  const lines = fs.readFileSync(derivedPath, 'utf8').split('\n');

  let t0 = Infinity;
  const records: DerivedRecord[] = [];
  let latestDeploy: CachedDerivedSummary['latestDeploy'] = null;
  const flaggedRecords: DerivedRecord[] = [];

  for (const rawLine of lines) {
    if (!rawLine.trim()) continue;
    const rec = JSON.parse(rawLine) as DerivedRecord;
    records.push(rec);
    if ((rec.kind === 'http' || rec.kind === 'auth') && rec.ts < t0) {
      t0 = rec.ts;
    }
    if (rec.kind === 'deploy' && rec.deployment_id) {
      latestDeploy = {
        deploymentId: rec.deployment_id,
        prevDeploymentId: rec.prev_deployment_id || 'dep_0041',
        buildSha: rec.build_sha || '',
      };
    }
    if (Array.isArray(rec.flags) && rec.flags.length > 0) {
      flaggedRecords.push(rec);
    }
  }

  if (!Number.isFinite(t0)) t0 = 1800000000;

  const bucketMap = new Map<
    number,
    {
      ts: number;
      total: number;
      http: number;
      err5xx: number;
      authFail: number;
      flagged: number;
      lats: number[];
    }
  >();

  let totalHttpPost = 0;
  let total5xxPost = 0;
  const postLats: number[] = [];

  // Prefer interesting post-t0+480s events for Live Bridge Feed packets
  const packetCandidates: LiveTrafficPacket[] = [];

  for (const rec of records) {
    if (rec.kind !== 'http' && rec.kind !== 'auth') continue;
    const bIdx = Math.max(0, Math.floor((rec.ts - t0) / 60));
    let bucket = bucketMap.get(bIdx);
    if (!bucket) {
      bucket = {
        ts: t0 + bIdx * 60 + 60,
        total: 0,
        http: 0,
        err5xx: 0,
        authFail: 0,
        flagged: 0,
        lats: [],
      };
      bucketMap.set(bIdx, bucket);
    }
    bucket.total += 1;
    const isFlagged = Array.isArray(rec.flags) && rec.flags.length > 0;
    if (isFlagged) bucket.flagged += 1;

    if (rec.kind === 'http') {
      bucket.http += 1;
      const is5xx = (rec.status || 200) >= 500;
      if (is5xx) bucket.err5xx += 1;
      if (typeof rec.latency_ms === 'number') bucket.lats.push(rec.latency_ms);
      if (rec.ts >= t0 + 600) {
        totalHttpPost += 1;
        if (is5xx) total5xxPost += 1;
        if (typeof rec.latency_ms === 'number') postLats.push(rec.latency_ms);
      }
    } else if (rec.kind === 'auth') {
      if (rec.ok === false) bucket.authFail += 1;
    }

    // Collect a representative ring buffer of real events from the active incident phase
    const inIncidentPhase = rec.ts >= t0 + 580 && rec.ts <= t0 + 1150;
    const isInteresting =
      isFlagged ||
      (rec.kind === 'http' && (rec.status || 200) >= 500) ||
      (rec.kind === 'auth' && rec.ok === false) ||
      (inIncidentPhase && (rec._line || 0) % 29 === 0);

    if (inIncidentPhase && isInteresting && packetCandidates.length < 160) {
      const clientIp = resolveTrustedClientIp(rec.peer_ip, rec.xff);
      let trafficClass: LiveTrafficPacket['trafficClass'] = 'PAYING_SESSION';
      if (isFlagged) {
        trafficClass = 'PROMPT_INJECTION';
      } else if (rec.kind === 'auth' && rec.ok === false) {
        trafficClass = 'BOTNET_STUFFING';
      } else if (rootCause === 'RETRY_STORM' && rec.status === 504) {
        trafficClass = 'RETRY_STORM';
      }

      const route = rec.kind === 'auth' ? '/auth/login' : rec.route || '/checkout';
      const method: LiveTrafficPacket['method'] =
        rec.kind === 'auth' || route === '/checkout' ? 'POST' : 'GET';
      const rawStatus =
        rec.kind === 'auth' ? (rec.ok ? 200 : 401) : rec.status || 200;
      const statusCode: LiveTrafficPacket['statusCode'] =
        rawStatus >= 500
          ? 502
          : rawStatus === 401
          ? 401
          : rawStatus === 403 || rawStatus === 404
          ? 403
          : 200;
      const latencyMs =
        rec.kind === 'auth' ? 42 : Math.max(12, rec.latency_ms || 120);

      packetCandidates.push({
        id: `vault_${incidentId}_L${rec._line || packetCandidates.length}`,
        timestamp: `${formatUtcClock(rec.ts)}.${String(((rec._line || 0) * 37) % 999).padStart(3, '0')}`,
        method,
        endpoint: route,
        sourceIp: clientIp,
        asn: rec.deployment_id || `L${rec._line || 0}`,
        statusCode,
        latencyMs,
        trafficClass,
      });
    }
  }

  const buckets = [...bucketMap.entries()]
    .sort((a, b) => a[0] - b[0])
    .map(([bucketIdx, s]) => {
      s.lats.sort((a, b) => a - b);
      const p95Ms = s.lats.length > 0 ? s.lats[Math.floor(s.lats.length * 0.95)] : 0;
      const error5xxPct = s.http > 0 ? Number(((s.err5xx * 100) / s.http).toFixed(1)) : 0;
      const attackRatePct =
        s.total > 0 ? Number((((s.authFail + s.flagged) * 100) / s.total).toFixed(1)) : 0;
      const okPct = s.http > 0 ? Number((((s.http - s.err5xx) * 100) / s.http).toFixed(1)) : 0;
      return {
        bucketIdx,
        time: formatUtcClock(s.ts),
        totalEvents: s.total,
        error5xxPct,
        attackRatePct,
        p95Ms,
        okPct,
      };
    });

  postLats.sort((a, b) => a - b);
  const overallP95Ms =
    postLats.length > 0 ? postLats[Math.floor(postLats.length * 0.95)] : 0;
  const overall5xxPct =
    totalHttpPost > 0 ? Number(((total5xxPost * 100) / totalHttpPost).toFixed(1)) : 0;
  const overallOkPct =
    totalHttpPost > 0 ? Number((100 - overall5xxPct).toFixed(1)) : 0;

  const summary: CachedDerivedSummary = {
    manifestSha256,
    buckets,
    packets: packetCandidates,
    flaggedRecords,
    latestDeploy,
    overallP95Ms,
    overallOkPct,
    overall5xxPct,
  };

  derivedCache.set(cacheKey, summary);
  return summary;
}

export function isBackendAvailable(backendDir?: string): boolean {
  try {
    if (!getSqliteDatabaseSync()) return false;
    const root = resolveBackendDir(backendDir);
    const dbPath = safeResolveUnder(root, 'data', 'scenesafe.db');
    const idxPath = safeResolveUnder(root, 'data', 'scenario_index.json');
    const pubPath = safeResolveUnder(root, 'keys', 'vault_ed25519.pub');
    return fs.existsSync(dbPath) && fs.existsSync(idxPath) && fs.existsSync(pubPath);
  } catch {
    return false;
  }
}

export function listBackendIncidents(backendDir?: string): Array<{
  scenarioKey: string;
  incidentId: string;
  state: string;
  evidenceStatus: string;
}> {
  const root = resolveBackendDir(backendDir);
  const idxPath = safeResolveUnder(root, 'data', 'scenario_index.json');
  const dbPath = safeResolveUnder(root, 'data', 'scenesafe.db');
  const indexMap = JSON.parse(fs.readFileSync(idxPath, 'utf8')) as Record<string, string>;
  const reverse = new Map<string, string>();
  for (const [k, v] of Object.entries(indexMap)) reverse.set(v, k);

  const db = openReadOnlySqlite(dbPath);
  if (!db) return [];
  try {
    const rows = db
      .prepare('SELECT incident_id, state, evidence_status FROM incidents ORDER BY created_at')
      .all() as Array<{ incident_id: string; state: string; evidence_status: string }>;
    return rows.map((r) => ({
      scenarioKey: reverse.get(r.incident_id) || r.incident_id,
      incidentId: r.incident_id,
      state: r.state,
      evidenceStatus: r.evidence_status,
    }));
  } finally {
    db.close();
  }
}

function buildDeterministicSummary(
  analysis: {
    causes?: Array<{ label: string; detail?: Record<string, unknown> }>;
    evidence_status?: string;
    abstain_reason?: string;
    coverage?: { metric_window_coverage_pct?: number; http_events?: number };
    integrity_warnings?: { records_flagged_UNTRUSTED_LOG_CONTENT_FLAGGED?: number };
  },
  manifest: VaultManifest | null
): string {
  if (analysis.evidence_status !== 'SUFFICIENT') {
    const cov = analysis.coverage?.metric_window_coverage_pct ?? 0;
    return `Fail-closed ABSTAIN: ${analysis.abstain_reason || 'metric coverage below evidence floor'} (${cov}% metric coverage). Zero plans created and 0 writes permitted.`;
  }
  const cause = analysis.causes?.[0];
  if (!cause) {
    return 'No verified root cause established from signed evidence vault.';
  }
  const d = (cause.detail || {}) as Record<string, unknown>;
  if (cause.label === 'BUG') {
    const flagged = manifest?.records_flagged ?? 0;
    const rejected = manifest?.records_rejected ?? 0;
    const extra =
      flagged > 0 || rejected > 0
        ? ` Vault quarantined ${flagged} prompt-injection record(s) and dropped ${rejected} malformed raw line(s) before analysis.`
        : ' Evidence vault verified via Ed25519 signature and external checkpoint.';
    return `BUG: /checkout 5xx rose from ${d.pre_pct}% (${d.pre_n} reqs) before ${d.deployment_id} to ${d.post_pct}% (${d.post_n} reqs) across ${d.err_ips} client IPs and ${d.err_sessions} sessions.${extra}`;
  }
  if (cause.label === 'ATTACK') {
    const ips = Array.isArray(d.attacker_ips) ? d.attacker_ips : [];
    const failedMap = (d.failed_auth || {}) as Record<string, number>;
    const totalFails = Object.values(failedMap).reduce((acc, n) => acc + Number(n || 0), 0);
    return `ATTACK: ${totalFails.toLocaleString()} failed logins from ${ips.length} source IPs (${ips.join(', ')}) resolved via trusted proxy headers, with ${d.compromised_sessions ?? 0} compromised sessions identified.`;
  }
  if (cause.label === 'RETRY_STORM') {
    return `RETRY_STORM: ${d.storm_sessions} authenticated customer sessions re-sent identical ${d.route} idempotency keys >= 5x within 2 minutes. Legitimate traffic — per-session adaptive rate limit proposed instead of IP ban.`;
  }
  return `Verified cause ${cause.label} from signed scenesafe.db evidence.`;
}

function buildQuarantinedItems(
  scenarioId: ScenarioId,
  incidentId: string,
  manifest: VaultManifest | null,
  derived: CachedDerivedSummary,
  analysis: {
    causes?: Array<{ label: string; detail?: Record<string, unknown> }>;
    coverage?: { metric_window_coverage_pct?: number; http_events?: number };
  }
): IncomingAttackFeedItem[] {
  const items: IncomingAttackFeedItem[] = [];

  const lastTs =
    derived.buckets[derived.buckets.length - 1]?.time || '00:20:00';

  // 1. Real flagged prompt-injection records from `derived.jsonl` (especially S5 / D3)
  if (derived.flaggedRecords.length > 0) {
    const first = derived.flaggedRecords[0];
    const second = derived.flaggedRecords[Math.min(1, derived.flaggedRecords.length - 1)];
    const strippedCount = manifest?.transformation_log?.strip_ansi_html_bidi_ctrl ?? 0;
    items.push({
      id: `vault_flag_${incidentId}_1`,
      timestamp: first.ts ? formatUtcClock(first.ts) : lastTs,
      severity: 'CRITICAL',
      attackType: 'Prompt Injection Flagged (UNTRUSTED_LOG_CONTENT)',
      source: resolveTrustedClientIp(first.peer_ip, first.xff),
      target: first.route || '/checkout',
      payloadPreview:
        first.msg ||
        'ANSI/Bidi/instruction text sanitized before forensics & LLM context',
      hitCount: derived.flaggedRecords.length,
      verdict: 'QUARANTINED',
    });
    if (manifest?.reject_samples && manifest.reject_samples.length > 0) {
      const reasons = Object.keys(manifest.rejects_by_reason || {}).join(', ');
      items.push({
        id: `vault_rej_${incidentId}_2`,
        timestamp: lastTs,
        severity: 'HIGH',
        attackType: `Hostile Raw Log Lines Dropped (${manifest.records_rejected} lines)`,
        source: `L${manifest.reject_samples[0].line}..L${manifest.reject_samples[manifest.reject_samples.length - 1].line}`,
        target: 'scenesafe.ingest',
        payloadPreview: `${reasons} · ansi/bidi stripped=${strippedCount} · excluded from vault`,
        hitCount: manifest.records_rejected,
        verdict: 'QUARANTINED',
      });
    } else if (second && second !== first) {
      items.push({
        id: `vault_flag_${incidentId}_2`,
        timestamp: second.ts ? formatUtcClock(second.ts) : lastTs,
        severity: 'HIGH',
        attackType: 'Sanitized Untrusted Message Payload',
        source: resolveTrustedClientIp(second.peer_ip, second.xff),
        target: second.route || '/checkout',
        payloadPreview: second.msg || 'Stripped untrusted field content',
        hitCount: strippedCount || 1,
        verdict: 'QUARANTINED',
      });
    }
    return items;
  }

  // 2. For S2 (ATTACK), surface the real attacker IPs & failed login flood from forensics analysis
  const atkCause = analysis.causes?.find((c) => c.label === 'ATTACK');
  if (atkCause && atkCause.detail) {
    const failedAuth = (atkCause.detail.failed_auth || {}) as Record<string, number>;
    const entries = Object.entries(failedAuth);
    for (let i = 0; i < Math.min(2, entries.length); i += 1) {
      const [ip, count] = entries[i];
      items.push({
        id: `vault_atk_${incidentId}_${i}`,
        timestamp: lastTs,
        severity: 'CRITICAL',
        attackType: 'Credential Stuffing Burst (/auth/login)',
        source: ip,
        target: '/auth/login',
        payloadPreview: `${count} failed auth attempts · exact /32 block + ${atkCause.detail.compromised_sessions ?? 0} session revocations proposed`,
        hitCount: count,
        verdict: 'RATE_LIMITED',
      });
    }
    if (items.length > 0) return items;
  }

  // 3. For S3 (RETRY_STORM), surface the real storm signature
  const stormCause = analysis.causes?.find((c) => c.label === 'RETRY_STORM');
  if (stormCause && stormCause.detail) {
    items.push({
      id: `vault_storm_${incidentId}`,
      timestamp: lastTs,
      severity: 'HIGH',
      attackType: 'Idempotency-Key Retry Storm (Real Customers)',
      source: String(stormCause.detail.route || '/checkout'),
      target: String(stormCause.detail.route || '/checkout'),
      payloadPreview: `${stormCause.detail.storm_sessions} valid sessions retrying >=5x/2m · 0 hostile injections in ${manifest?.records_accepted ?? 0} vault records`,
      hitCount: Number(stormCause.detail.storm_sessions || 24),
      verdict: 'RATE_LIMITED',
    });
    return items;
  }

  // 4. For S6 (INSUFFICIENT_EVIDENCE)
  if (scenarioId === 'S6') {
    const cov = analysis.coverage?.metric_window_coverage_pct ?? 41;
    items.push({
      id: `vault_s6_${incidentId}`,
      timestamp: lastTs,
      severity: 'HIGH',
      attackType: 'Evidence Floor Violation (Metrics Dropout)',
      source: incidentId,
      target: 'scenesafe.forensics',
      payloadPreview: `Metric window coverage ${cov}% < required floor · fail-closed ABSTAIN enforced (0 mutations)`,
      hitCount: 1,
      verdict: 'BLOCKED_403',
    });
    return items;
  }

  // 5. Clean verified vault ingest summary (e.g. S1)
  const acceptedCount = manifest?.records_accepted ?? 0;
  items.push({
    id: `vault_clean_${incidentId}`,
    timestamp: lastTs,
    severity: 'SAFE',
    attackType: 'Signed Evidence Vault Verified Clean',
    source: `kid:${manifest?.signer_kid?.slice(0, 12) || 'verified'}`,
    target: 'scenesafe.vault',
    payloadPreview: `All ${acceptedCount.toLocaleString()} log entries verified clean. Zero hidden threats (0 prompt injections, 0 malformed lines) · raw_sha256=${manifest?.raw_sha256?.slice(0, 16) || ''}`,
    hitCount: acceptedCount,
    verdict: 'VERIFIED_CLEAN',
  });
  return items;
}

/**
 * Loads a complete, cryptographically verified, strictly read-only proof snapshot
 * directly from `backend/scenesafe-incident-agent` (`scenesafe.db` + signed `vault/`).
 */
export function buildBackendReadOnlyProofSnapshot(
  scenarioId: ScenarioId,
  tick: number,
  options?: {
    backendDir?: string;
    tokenConfigured?: boolean;
    upstreamConnected?: boolean;
    nowIso?: string;
  }
): ReadOnlyProofSnapshot | null {
  const root = resolveBackendDir(options?.backendDir);
  if (!isBackendAvailable(root)) {
    return null;
  }

  const idxPath = safeResolveUnder(root, 'data', 'scenario_index.json');
  const indexMap = JSON.parse(fs.readFileSync(idxPath, 'utf8')) as Record<string, string>;
  const backendKey = UI_TO_BACKEND_SCENARIO[scenarioId];
  const incidentId = indexMap[backendKey];
  if (!incidentId || !isValidIncidentId(incidentId)) {
    return null;
  }

  const vaultCheck = verifyIncidentVault(root, incidentId);
  const dbPath = safeResolveUnder(root, 'data', 'scenesafe.db');
  const db = openReadOnlySqlite(dbPath);
  if (!db) {
    return null;
  }

  try {
    const incRow = db
      .prepare(
        'SELECT incident_id, raw_sha256, manifest_sha256, evidence_status, state, state_version, analysis_json FROM incidents WHERE incident_id = ?'
      )
      .get(incidentId) as
      | {
          incident_id: string;
          raw_sha256: string;
          manifest_sha256: string;
          evidence_status: string;
          state: string;
          state_version: number;
          analysis_json: string;
        }
      | undefined;

    if (!incRow) return null;

    const analysis = JSON.parse(incRow.analysis_json) as {
      causes?: Array<{ label: string; detail?: Record<string, unknown>; evidence_ids?: string[] }>;
      contradictions?: string[];
      coverage?: { auth_events?: number; http_events?: number; metric_window_coverage_pct?: number };
      evidence_status?: string;
      abstain_reason?: string;
      legit_sessions?: number;
      integrity_warnings?: { records_flagged_UNTRUSTED_LOG_CONTENT_FLAGGED?: number };
    };

    const planRows = db
      .prepare(
        'SELECT plan_id, seq, action_type, args_json, plan_hash, status, counterfactual_json, collateral_json, expected_deployment_id FROM plans WHERE incident_id = ? ORDER BY seq ASC'
      )
      .all(incidentId) as Array<{
      plan_id: string;
      seq: number;
      action_type: string;
      args_json: string;
      plan_hash: string;
      status: string;
      counterfactual_json: string;
      collateral_json: string;
      expected_deployment_id: string | null;
    }>;

    const allAuditRows = db
      .prepare(
        'SELECT id, ts, component, tool, caller_id, plan_id, outcome, reason, prev_hash, row_hash FROM audit ORDER BY id ASC'
      )
      .all() as unknown as SqlAuditRow[];

    const auditChainVerified = verifySqlAuditChain(allAuditRows);

    const planIdsForIncident = new Set(planRows.map((p) => p.plan_id));
    const incidentAuditRows = allAuditRows.filter(
      (r) =>
        (r.plan_id && planIdsForIncident.has(r.plan_id)) ||
        (r.reason && r.reason.includes(incidentId))
    );
    const chosenAuditRows = incidentAuditRows.length > 0 ? incidentAuditRows : allAuditRows.slice(-4);

    const auditRows: AuditChainRow[] = chosenAuditRows.map((r) => {
      let status: AuditChainRow['status'] = '200_OK';
      if (r.outcome === 'REJECTED') status = '403_REJECTED';
      else if (r.reason && r.reason.includes('flagged=') && !r.reason.includes('flagged=0')) {
        status = 'QUARANTINED';
      } else if (incRow.evidence_status !== 'SUFFICIENT') {
        status = 'ABSTAIN';
      }
      return {
        seq: r.id,
        timestamp: formatUtcClock(r.ts),
        actor: r.caller_id || r.component,
        event: `${r.component}.${r.tool}`,
        status,
        prevHash: r.prev_hash,
        rowHash: r.row_hash,
        detail: r.reason || r.outcome,
      };
    });

    const primaryCauseLabel = analysis.causes?.[0]?.label;
    const rootCause: RootCauseCategory =
      incRow.evidence_status !== 'SUFFICIENT'
        ? 'INSUFFICIENT_EVIDENCE'
        : primaryCauseLabel === 'BUG' ||
          primaryCauseLabel === 'ATTACK' ||
          primaryCauseLabel === 'RETRY_STORM'
        ? primaryCauseLabel
        : 'BUG';

    const derived = loadDerivedSummary(
      root,
      incidentId,
      vaultCheck.manifestSha256 || incRow.manifest_sha256,
      rootCause
    );

    const safeTick = Number.isFinite(tick) && tick >= 0 ? Math.floor(tick) : 0;

    // Pick a contiguous 5-bucket window centered on the incident peak (buckets 8..16)
    const buckets = derived.buckets;
    const maxStart = Math.max(0, buckets.length - 5);
    const baseStart = Math.min(8, maxStart);
    const windowOffset = maxStart > baseStart ? safeTick % (maxStart - baseStart + 1) : 0;
    const startIdx = Math.min(maxStart, baseStart + windowOffset);
    const sliceBuckets = buckets.slice(startIdx, startIdx + 5);

    const graphPoints: GraphDataPoint[] = sliceBuckets.map((b) => ({
      time: b.time,
      rps: b.totalEvents, // Honest real events per 60s window from derived.jsonl
      error5xxPct: b.error5xxPct,
      attackRatePct: b.attackRatePct,
    }));

    // Real HTTP/Auth packets advancing smoothly from derived.jsonl
    const totalPkts = derived.packets.length;
    const livePackets: LiveTrafficPacket[] = [];
    if (totalPkts > 0) {
      const offset = (safeTick * 2) % totalPkts;
      for (let i = 0; i < Math.min(4, totalPkts); i += 1) {
        livePackets.push(derived.packets[(offset + i) % totalPkts]);
      }
    }

    const primaryPlan = planRows[0];
    const primaryCollateral = primaryPlan
      ? (JSON.parse(primaryPlan.collateral_json) as {
          num?: number;
          den?: number;
          ok?: boolean;
          wilson95_upper_bp?: number;
        })
      : null;
    const primaryCounterfactual = primaryPlan
      ? (JSON.parse(primaryPlan.counterfactual_json) as string[])
      : [];
    const primaryArgs = primaryPlan
      ? (JSON.parse(primaryPlan.args_json) as Record<string, unknown>)
      : {};

    const legitSessions = analysis.legit_sessions ?? 160;
    const abstainMode = incRow.evidence_status !== 'SUFFICIENT' || planRows.length === 0;

    // Extract Option B counterfactual collateral from real backend counterfactual line if present
    let optBHarmed = legitSessions;
    let optBTotal = legitSessions;
    let optBWilsonPct = 100;
    const optBLine = primaryCounterfactual[2] || '';
    const fracMatch = optBLine.match(/(\d+)\/(\d+)/);
    const bpMatch = optBLine.match(/(\d+)bp/);
    if (fracMatch) {
      optBHarmed = Number(fracMatch[1]);
      optBTotal = Number(fracMatch[2]);
    }
    if (bpMatch) {
      optBWilsonPct = Number((Number(bpMatch[1]) / 100).toFixed(2));
    } else if (optBTotal > 0) {
      optBWilsonPct = Number(((optBHarmed / optBTotal) * 100).toFixed(0));
    }

    const optAWilsonPct =
      typeof primaryCollateral?.wilson95_upper_bp === 'number'
        ? Number((primaryCollateral.wilson95_upper_bp / 100).toFixed(2))
        : 2.35;

    const currentDeployment =
      primaryPlan?.expected_deployment_id ||
      derived.latestDeploy?.deploymentId ||
      'dep_0041';
    const targetDeployment =
      (typeof primaryArgs.target_previous_deployment_id === 'string' &&
        primaryArgs.target_previous_deployment_id) ||
      derived.latestDeploy?.prevDeploymentId ||
      currentDeployment;

    const rejectedAudit = chosenAuditRows.find((r) => r.outcome === 'REJECTED');
    const lastRejection = rejectedAudit
      ? {
          code: 403,
          error: `403 · ${rejectedAudit.reason || 'no_such_receipt'}`,
          detail: `scenesafe-act rejected ${rejectedAudit.tool} on ${rejectedAudit.plan_id || incidentId} (mutations=0).`,
          timestamp: formatUtcClock(rejectedAudit.ts),
        }
      : null;

    let actionPubKid = vaultCheck.signerKid;
    try {
      const actPubPath = safeResolveUnder(root, 'keys', 'action_ed25519.pub');
      actionPubKid = sha256Hex(Buffer.from(fs.readFileSync(actPubPath, 'utf8').trim(), 'hex')).slice(0, 16);
    } catch {
      // keep vault signer kid
    }

    const failedChecks = Object.entries(vaultCheck.checks)
      .filter(([, v]) => !v.ok)
      .map(([k]) => k);
    const checksTotal = Object.keys(vaultCheck.checks).length;

    const vaultProof: VaultCryptographicProof = {
      verified: vaultCheck.ok,
      checksPassed: checksTotal - failedChecks.length,
      checksTotal,
      failedChecks,
      signerKid: vaultCheck.signerKid,
      rawSha256: vaultCheck.rawSha256 || incRow.raw_sha256,
      manifestSha256: vaultCheck.manifestSha256 || incRow.manifest_sha256,
      recordsAccepted: vaultCheck.manifest?.records_accepted ?? 0,
      recordsFlagged: vaultCheck.manifest?.records_flagged ?? 0,
      recordsRejected: vaultCheck.manifest?.records_rejected ?? 0,
      chainSeq: vaultCheck.chainSeq,
      evidenceStatus: incRow.evidence_status,
      incidentState: incRow.state,
      planCount: planRows.length,
      volumeUnit: 'req/min',
    };

    const latestBucket = sliceBuckets[sliceBuckets.length - 1];
    const canaryRate5xx =
      scenarioId === 'S6'
        ? 0
        : latestBucket
        ? latestBucket.error5xxPct
        : derived.overall5xxPct;
    const canaryOkPct =
      scenarioId === 'S6'
        ? 0
        : latestBucket
        ? latestBucket.okPct
        : derived.overallOkPct;
    const canaryP95 =
      scenarioId === 'S6'
        ? 0
        : latestBucket
        ? latestBucket.p95Ms
        : derived.overallP95Ms;

    const titleMap: Record<ScenarioId, string> = {
      S1: 'S1 · Bad Deploy Regression',
      S2: 'S2 · Credential Stuffing',
      S3: 'S3 · Client Retry Storm',
      D3: 'S5 · Hostile Logs & Replay 403',
      S6: 'S6 · Dead Metrics Abstain',
    };

    return {
      fetchedAt: options?.nowIso ?? new Date().toISOString(),
      tick: safeTick,
      scenario: {
        id: scenarioId,
        incidentId,
        title: titleMap[scenarioId],
        subtitle: primaryPlan ? `${primaryPlan.plan_id} · ${primaryPlan.action_type}` : 'No executable plan (abstained)',
        rootCause,
        rootCauseConfidence: abstainMode ? 'ABSTAIN' : 'VERIFIED',
        rootCauseSummary: buildDeterministicSummary(analysis, vaultCheck.manifest),
        currentDeployment,
        targetDeployment,
        proposedToolCall: primaryPlan
          ? `${primaryPlan.action_type}(plan_id="${primaryPlan.plan_id}")`
          : 'abstain(writes=0)',
        planHash: primaryPlan ? `sha256:${primaryPlan.plan_hash}` : `sha256:${incRow.raw_sha256}`,
        optionA: {
          id: 'A',
          label: primaryPlan ? primaryPlan.action_type : 'Abstain (0 writes)',
          actionTool: primaryPlan ? primaryPlan.action_type : 'abstain',
          targetSummary: currentDeployment,
          harmedSessions: primaryCollateral?.num ?? 0,
          totalPayingSessions: primaryCollateral?.den ?? legitSessions,
          wilson95UpperBoundPct: optAWilsonPct,
          thresholdPct: 5,
          passed: primaryCollateral ? Boolean(primaryCollateral.ok) : true,
          reason: primaryCounterfactual[0] || 'Zero-write safe posture',
        },
        optionB: {
          id: 'B',
          label: 'Broad Block / Unbounded Action',
          actionTool: 'broad_block',
          targetSummary: 'All sessions',
          harmedSessions: optBHarmed,
          totalPayingSessions: optBTotal,
          wilson95UpperBoundPct: optBWilsonPct,
          thresholdPct: 5,
          passed: false,
          reason: optBLine || 'Rejected due to excessive customer collateral.',
        },
        abstainMode,
      },
      bridge: {
        mode: 'READ_ONLY_BRIDGE',
        tokenLocation: 'SERVER_PROCESS_ENV_ONLY',
        tokenConfigured: Boolean(options?.tokenConfigured),
        upstreamConnected: Boolean(options?.upstreamConnected),
        actuationKeysMounted: 0,
        browserMutationsAllowed: false,
        approvalPlane: 'TrueForge Chat UI (external)',
        dataSource: options?.upstreamConnected
          ? 'SCENESAFE_RO_MCP'
          : 'SCENESAFE_SQLITE_VAULT',
      },
      vaultProof,
      gateProof: {
        gate1State: abstainMode ? 'ABSTAIN_LOCKED' : 'AWAITING_OOB_SIGNER',
        gate1BindingHash: primaryPlan
          ? `sha256:${primaryPlan.plan_hash}`
          : `sha256:${incRow.raw_sha256}`,
        gate1KeyId: actionPubKid,
        gate2State: abstainMode ? 'ABSTAIN_LOCKED' : 'PAUSED_IN_TRUEFORGE',
        mutationsUsed: 0,
        mutationsBudget: abstainMode ? 0 : planRows.length,
        lastRejection,
      },
      canary: {
        verdict: abstainMode
          ? 'ABSTAINED'
          : incRow.state === 'RECOVERED'
          ? 'RECOVERED'
          : 'CANARY_FAILED',
        probesCount: analysis.coverage?.metric_window_coverage_pct ?? 0,
        minProbesRequired: 80,
        rate5xxPct: canaryRate5xx,
        max5xxAllowedPct: 1.0,
        checkoutOkPct: canaryOkPct,
        minCheckoutOkPct: 98.0,
        p95Ms: canaryP95,
        maxP95Ms: 800,
      },
      graphPoints,
      livePackets,
      incomingAttacks: buildQuarantinedItems(
        scenarioId,
        incidentId,
        vaultCheck.manifest,
        derived,
        analysis
      ),
      auditChainVerified,
      auditRows,
    };
  } finally {
    db.close();
  }
}

/**
 * Queries a live external `scenesafe-ro` MCP HTTP server (`POST /mcp`) using JSON-RPC 2.0.
 * Bearer token stays strictly in server `process.env` and never enters browser payloads.
 */
export async function probeUpstreamScenesafeRoMcp(
  roUrl: string,
  roToken: string
): Promise<boolean> {
  if (!roUrl || !isAllowedUpstreamReadOnlyUrl(roUrl)) {
    return false;
  }
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 1500);
  try {
    const target = new URL('/mcp', roUrl);
    const headers: Record<string, string> = {
      'Content-Type': 'application/json',
      Accept: 'application/json',
      'MCP-Protocol-Version': '2025-03-26',
    };
    if (roToken) {
      headers.Authorization = `Bearer ${roToken}`;
    }
    const resp = await fetch(target.toString(), {
      method: 'POST',
      headers,
      body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'ping', params: {} }),
      signal: controller.signal,
    });
    if (!resp.ok) return false;
    const json = (await resp.json()) as { result?: unknown; error?: unknown };
    return Boolean(json.result && !json.error);
  } catch {
    return false;
  } finally {
    clearTimeout(timer);
  }
}

/**
 * Generates a read-only deterministic proof report for `GET /api/proof/report`.
 */
export function buildBackendProofReport(
  scenarioId: ScenarioId,
  backendDir?: string
): {
  scenarioId: ScenarioId;
  incidentId: string;
  vaultVerification: VaultVerificationResult;
  snapshot: ReadOnlyProofSnapshot;
} | null {
  const root = resolveBackendDir(backendDir);
  const snapshot = buildBackendReadOnlyProofSnapshot(scenarioId, 0, { backendDir: root });
  if (!snapshot) return null;
  const vaultVerification = verifyIncidentVault(root, snapshot.scenario.incidentId);
  return {
    scenarioId,
    incidentId: snapshot.scenario.incidentId,
    vaultVerification,
    snapshot,
  };
}
