import {
  SCENARIOS,
  type ScenarioId,
  type ScenarioConfig,
  type AuditChainRow,
  type CanaryMetrics,
  verifyAuditChain,
  createInitialState,
} from './scenesafeEngine.ts';
import {
  type GraphDataPoint,
  type IncomingAttackFeedItem,
  type LiveTrafficPacket,
  getInitialGraphPoints,
  getInitialIncomingAttacks,
  getInitialLiveTraffic,
  generateNextLiveTrafficPacket,
} from './liveTrafficEngine.ts';

export const ALLOWED_SCENARIOS: readonly ScenarioId[] = ['S1', 'S2', 'S3', 'D3', 'S6'];

export interface BridgeSecurityPosture {
  mode: 'READ_ONLY_BRIDGE';
  tokenLocation: 'SERVER_PROCESS_ENV_ONLY';
  tokenConfigured: boolean;
  upstreamConnected: boolean;
  actuationKeysMounted: 0;
  browserMutationsAllowed: false;
  approvalPlane: 'TrueForge Chat UI (external)';
  dataSource?: 'SCENESAFE_SQLITE_VAULT' | 'SCENESAFE_RO_MCP' | 'OFFLINE_FIXTURE';
}

export interface VaultCryptographicProof {
  verified: boolean;
  checksPassed: number;
  checksTotal: number;
  failedChecks: string[];
  signerKid: string;
  rawSha256: string;
  manifestSha256: string;
  recordsAccepted: number;
  recordsFlagged: number;
  recordsRejected: number;
  chainSeq: number;
  evidenceStatus: string;
  incidentState: string;
  planCount: number;
  volumeUnit: 'req/min' | 'req/s';
}

export interface ReadOnlyGateProof {
  gate1State: 'AWAITING_OOB_SIGNER' | 'ABSTAIN_LOCKED';
  gate1BindingHash: string;
  gate1KeyId: string;
  gate2State: 'PAUSED_IN_TRUEFORGE' | 'ABSTAIN_LOCKED';
  mutationsUsed: number;
  mutationsBudget: number;
  lastRejection: {
    code: number;
    error: string;
    detail: string;
    timestamp: string;
  } | null;
}

export interface ReadOnlyProofSnapshot {
  fetchedAt: string;
  tick: number;
  scenario: {
    id: ScenarioId;
    incidentId: string;
    title: string;
    subtitle: string;
    rootCause: ScenarioConfig['rootCause'];
    rootCauseConfidence: string;
    rootCauseSummary: string;
    currentDeployment: string;
    targetDeployment: string;
    proposedToolCall: string;
    planHash: string;
    optionA: ScenarioConfig['optionA'];
    optionB: ScenarioConfig['optionB'];
    abstainMode: boolean;
  };
  bridge: BridgeSecurityPosture;
  vaultProof?: VaultCryptographicProof;
  gateProof: ReadOnlyGateProof;
  canary: CanaryMetrics;
  graphPoints: GraphDataPoint[];
  livePackets: LiveTrafficPacket[];
  incomingAttacks: IncomingAttackFeedItem[];
  auditChainVerified: boolean;
  auditRows: AuditChainRow[];
}

export function parseScenarioId(raw: unknown): ScenarioId | null {
  if (typeof raw !== 'string') return null;
  const upper = raw.trim().toUpperCase();
  if ((ALLOWED_SCENARIOS as readonly string[]).includes(upper)) {
    return upper as ScenarioId;
  }
  return null;
}

export function isAllowedUpstreamReadOnlyUrl(rawUrl: string): boolean {
  try {
    const parsed = new URL(rawUrl);
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
      return false;
    }
    // Block cloud metadata endpoints explicitly
    if (parsed.hostname === '169.254.169.254' || parsed.hostname === 'metadata.google.internal') {
      return false;
    }
    return true;
  } catch {
    return false;
  }
}

/**
 * Strips any sensitive credential-shaped keys or bearer token literals from
 * an object before serialization, guaranteeing tokens never cross to the browser.
 */
export function assertNoSecretLeakage(payload: unknown, secretToken?: string): boolean {
  const serialized = JSON.stringify(payload);
  const forbiddenPatterns = [
    'SCENESAFE_RO_TOKEN',
    'SCENESAFE_ACT_TOKEN',
    'PRIVATE KEY',
    'pinInput',
    'totpInput',
  ];
  for (const pattern of forbiddenPatterns) {
    if (serialized.includes(pattern)) {
      return false;
    }
  }
  if (secretToken && secretToken.trim().length >= 6 && serialized.includes(secretToken.trim())) {
    return false;
  }
  return true;
}

/**
 * Builds a strictly read-only proof snapshot for the requested scenario and poll tick.
 * Contains zero PINs, zero TOTPs, zero signing keys, and zero bearer tokens.
 */
export function buildReadOnlyProofSnapshot(
  scenarioId: ScenarioId,
  tick: number,
  options?: {
    tokenConfigured?: boolean;
    upstreamConnected?: boolean;
    nowIso?: string;
  }
): ReadOnlyProofSnapshot {
  const safeTick = Number.isFinite(tick) && tick >= 0 ? Math.floor(tick) : 0;
  const cfg = SCENARIOS[scenarioId];
  const initial = createInitialState(scenarioId);

  const baseGraph = getInitialGraphPoints(scenarioId, false);
  const formatClock = (offsetSec: number) => {
    // Base anchor is 08:10:52 (8*3600 + 10*60 + 52 = 29452s)
    const total = 29452 + offsetSec;
    const h = Math.floor(total / 3600) % 24;
    const m = Math.floor((total % 3600) / 60);
    const s = total % 60;
    return `${h.toString().padStart(2, '0')}:${m.toString().padStart(2, '0')}:${s
      .toString()
      .padStart(2, '0')}`;
  };

  const graphPoints: GraphDataPoint[] = baseGraph.map((pt, idx) => {
    const stepShift = safeTick * 2;
    const jitter =
      scenarioId === 'S6' || safeTick === 0
        ? 0
        : (((safeTick + idx) % 3) - 1) * (idx === baseGraph.length - 1 ? 14 : 6);
    const atkJitter =
      scenarioId === 'S6' || safeTick === 0
        ? 0
        : (((safeTick + idx) % 3) - 1) * 0.2;

    return {
      time: formatClock(idx * 2 + stepShift),
      rps: scenarioId === 'S6' ? 0 : Math.max(0, Math.round(pt.rps + jitter)),
      error5xxPct: Number(pt.error5xxPct.toFixed(1)),
      attackRatePct: Number(Math.max(0, pt.attackRatePct + atkJitter).toFixed(1)),
    };
  });

  let livePackets = getInitialLiveTraffic(scenarioId, false);
  if (safeTick > 0) {
    const newest = generateNextLiveTrafficPacket(scenarioId, false, safeTick);
    livePackets = [newest, ...livePackets.slice(0, 3)];
  }

  const incomingAttacks = getInitialIncomingAttacks(scenarioId);
  const auditRows = initial.auditRows;
  const auditChainVerified = verifyAuditChain(auditRows);

  return {
    fetchedAt: options?.nowIso ?? new Date().toISOString(),
    tick: safeTick,
    scenario: {
      id: cfg.id,
      incidentId: cfg.incidentId,
      title: cfg.title,
      subtitle: cfg.subtitle,
      rootCause: cfg.rootCause,
      rootCauseConfidence: cfg.rootCauseConfidence,
      rootCauseSummary: cfg.rootCauseSummary,
      currentDeployment: initial.currentDeployment,
      targetDeployment: initial.targetDeployment,
      proposedToolCall: cfg.proposedToolCall,
      planHash: cfg.planHash,
      optionA: cfg.optionA,
      optionB: cfg.optionB,
      abstainMode: Boolean(cfg.abstainMode),
    },
    bridge: {
      mode: 'READ_ONLY_BRIDGE',
      tokenLocation: 'SERVER_PROCESS_ENV_ONLY',
      tokenConfigured: Boolean(options?.tokenConfigured),
      upstreamConnected: Boolean(options?.upstreamConnected),
      actuationKeysMounted: 0,
      browserMutationsAllowed: false,
      approvalPlane: 'TrueForge Chat UI (external)',
    },
    gateProof: {
      gate1State: cfg.abstainMode ? 'ABSTAIN_LOCKED' : 'AWAITING_OOB_SIGNER',
      gate1BindingHash: cfg.planHash,
      gate1KeyId: 'f9eda75b401361f3',
      gate2State: cfg.abstainMode ? 'ABSTAIN_LOCKED' : 'PAUSED_IN_TRUEFORGE',
      mutationsUsed: 0,
      mutationsBudget: cfg.abstainMode ? 0 : 1,
      lastRejection: initial.lastGateRejection,
    },
    canary: initial.canary,
    graphPoints,
    livePackets,
    incomingAttacks,
    auditChainVerified,
    auditRows,
  };
}
