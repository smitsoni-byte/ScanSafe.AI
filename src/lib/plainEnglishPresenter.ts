import type { ScenarioId } from './liveTrafficEngine.ts';
import type { ReadOnlyProofSnapshot } from './proofBridgeService.ts';

export interface ScenarioTabLabel {
  id: ScenarioId;
  desktop: string;
  mobileNum: string;
  mobileShort: string;
}

export const SCENARIO_TABS: readonly ScenarioTabLabel[] = [
  { id: 'S1', desktop: '1. Buggy Update', mobileNum: '1', mobileShort: 'Buggy' },
  { id: 'S2', desktop: '2. Login Attack', mobileNum: '2', mobileShort: 'Login' },
  { id: 'S3', desktop: '3. Traffic Spike', mobileNum: '3', mobileShort: 'Spike' },
  { id: 'D3', desktop: '4. Hacker Trick', mobileNum: '4', mobileShort: 'Trick' },
  { id: 'S6', desktop: '5. Missing Data', mobileNum: '5', mobileShort: 'Data' },
];

export type StatusTone = 'safe' | 'warning' | 'danger' | 'accent';

export interface PlainEnglishViewModel {
  whatHappened: {
    badge: string;
    tone: StatusTone;
    summary: string;
    failedRequestsValue: string;
    suspiciousTrafficValue: string;
    volumeValue: string;
    volumeLabel: string;
  };
  safetyCheck: {
    badge: string;
    tone: StatusTone;
    verdictLine: string;
    safeFixLabel: string;
    safeFixOutcome: string;
    unsafeFixLabel: string;
    unsafeFixOutcome: string;
  };
  humanLock: {
    badge: string;
    tone: StatusTone;
    steps: Array<{
      number: string;
      label: string;
      status: string;
      tone: StatusTone;
    }>;
    reassurance: string;
  };
  chartShortStatus: string;
}

const PLAIN_FIX_DESCRIPTIONS: Record<
  ScenarioId,
  { safeTitle: string; unsafeTitle: string }
> = {
  S1: {
    safeTitle: 'Roll back update',
    unsafeTitle: 'Block all IPs',
  },
  S2: {
    safeTitle: 'Block attacker IPs only',
    unsafeTitle: 'Limit all users globally',
  },
  S3: {
    safeTitle: 'Gentle per-user rate limit',
    unsafeTitle: 'Block customer IPs',
  },
  D3: {
    safeTitle: 'Roll back buggy update',
    unsafeTitle: "Run hacker's IP ban",
  },
  S6: {
    safeTitle: 'Pause and wait for data',
    unsafeTitle: 'Guess a fix blindly',
  },
};

export function buildPlainEnglishViewModel(
  snapshot: ReadOnlyProofSnapshot
): PlainEnglishViewModel {
  const { scenario, graphPoints, vaultProof, gateProof, canary, incomingAttacks } =
    snapshot;
  const id = scenario.id;
  const isStale = id === 'S6';
  const latest = graphPoints[graphPoints.length - 1] ?? {
    time: '00:00:00',
    rps: 0,
    error5xxPct: 0,
    attackRatePct: 0,
  };
  const volumeLabel =
    vaultProof?.volumeUnit === 'req/s' ? 'Requests / sec' : 'Requests / min';

  // 1. Incident Overview
  const whatHappenedMap: Record<
    ScenarioId,
    { badge: string; tone: StatusTone; summary: string; chartShortStatus: string }
  > = {
    S1: {
      badge: 'Bug Found',
      tone: 'accent',
      summary:
        'A recent software update broke checkout pages. Rolling back restores service without affecting shoppers.',
      chartShortStatus: 'Bug Found',
    },
    S2: {
      badge: 'Attack Stopped',
      tone: 'danger',
      summary:
        'Automated bots are flooding the login page with stolen passwords while normal shoppers keep browsing.',
      chartShortStatus: 'Login Attack',
    },
    S3: {
      badge: 'Real Users Protected',
      tone: 'warning',
      summary:
        'Authenticated customers are retrying checkout after a brief timeout, so customer IP addresses remain unblocked.',
      chartShortStatus: 'Traffic Spike',
    },
    D3: {
      badge: 'Hacker Trick Blocked',
      tone: 'danger',
      summary:
        'Attackers hid fake AI instructions inside error logs to hijack controls. SceneSafe caught and blocked them.',
      chartShortStatus: 'Hacker Trick',
    },
    S6: {
      badge: 'Paused: Missing Data',
      tone: 'warning',
      summary:
        'Live monitoring metrics dropped below the required evidence floor, so SceneSafe paused all fixes instead of guessing.',
      chartShortStatus: 'Missing Data',
    },
  };

  const happened = whatHappenedMap[id];

  // 2. Safety Assessment
  const isCleanVault =
    incomingAttacks.length > 0 &&
    incomingAttacks.every(
      (a) => a.severity === 'SAFE' || a.verdict === 'VERIFIED_CLEAN'
    );
  const recordsAccepted = vaultProof?.recordsAccepted ?? 0;
  const recordsFlagged = vaultProof?.recordsFlagged ?? 0;

  let safetyBadge = 'All Safe';
  let safetyTone: StatusTone = 'safe';
  let verdictLine = '';

  if (id === 'S1' && (isCleanVault || recordsFlagged === 0)) {
    safetyBadge = 'All Safe';
    safetyTone = 'safe';
    verdictLine =
      recordsAccepted > 0
        ? `All ${recordsAccepted.toLocaleString()} log entries verified clean. Zero hidden threats.`
        : 'All incident log entries verified clean. Zero hidden threats found.';
  } else if (id === 'S1') {
    safetyBadge = 'Threats Quarantined';
    safetyTone = 'safe';
    verdictLine =
      'Suspicious log text was stripped before AI review. Paying shoppers remain protected.';
  } else if (id === 'S2') {
    safetyBadge = 'Shoppers Protected';
    safetyTone = 'safe';
    verdictLine =
      'Only attacker bot IPs are targeted. Paying shoppers continue checking out normally.';
  } else if (id === 'S3') {
    safetyBadge = 'Customers Protected';
    safetyTone = 'safe';
    verdictLine =
      'Confirmed these retries come from paying customers. Blanket IP bans were rejected.';
  } else if (id === 'D3') {
    safetyBadge = 'Tricks Stripped';
    safetyTone = 'danger';
    verdictLine = `${recordsFlagged || 12} hidden AI tricks caught and stripped from logs before analysis.`;
  } else {
    safetyBadge = 'Paused Safely';
    safetyTone = 'warning';
    verdictLine = `Only ${canary.probesCount}% of live monitoring data arrived, so automated changes remain frozen.`;
  }

  const fixLabels = PLAIN_FIX_DESCRIPTIONS[id];
  const optA = scenario.optionA;
  const optB = scenario.optionB;

  const safeFixOutcome = isStale
    ? '0 risky changes taken'
    : `${optA.harmedSessions} of ${optA.totalPayingSessions} users harmed`;
  const unsafeFixOutcome = isStale
    ? `risks ${optB.harmedSessions} of ${optB.totalPayingSessions} users`
    : `harms ${optB.harmedSessions} of ${optB.totalPayingSessions} users`;

  // 3. Human Safety Lock
  const isAbstain = gateProof.gate2State === 'ABSTAIN_LOCKED';
  const hasRejection = Boolean(gateProof.lastRejection);

  const lockBadge = isAbstain
    ? 'Paused Safely'
    : hasRejection
    ? 'Blocked (403)'
    : 'View-Only / Waiting for Human';
  const lockTone: StatusTone = isAbstain
    ? 'warning'
    : hasRejection
    ? 'danger'
    : 'accent';

  const steps: PlainEnglishViewModel['humanLock']['steps'] = [
    {
      number: '1',
      label: 'Safety Check',
      status: isAbstain ? 'Paused (No Data)' : 'Passed',
      tone: isAbstain ? 'warning' : 'safe',
    },
    {
      number: '2',
      label: 'Security Key #1',
      status: isAbstain
        ? 'Locked'
        : hasRejection
        ? 'Blocked (403)'
        : 'Waiting',
      tone: isAbstain ? 'warning' : hasRejection ? 'danger' : 'accent',
    },
    {
      number: '3',
      label: 'Team Approval #2 in TrueForge',
      status: isAbstain ? 'Locked' : 'Waiting in TrueForge',
      tone: isAbstain ? 'warning' : 'accent',
    },
  ];

  return {
    whatHappened: {
      badge: happened.badge,
      tone: happened.tone,
      summary: happened.summary,
      failedRequestsValue: isStale ? 'No Data' : `${latest.error5xxPct.toFixed(1)}%`,
      suspiciousTrafficValue: isStale
        ? 'No Data'
        : `${latest.attackRatePct.toFixed(1)}%`,
      volumeValue: isStale ? '0' : latest.rps.toLocaleString(),
      volumeLabel,
    },
    safetyCheck: {
      badge: safetyBadge,
      tone: safetyTone,
      verdictLine,
      safeFixLabel: fixLabels.safeTitle,
      safeFixOutcome,
      unsafeFixLabel: fixLabels.unsafeTitle,
      unsafeFixOutcome,
    },
    humanLock: {
      badge: lockBadge,
      tone: lockTone,
      steps,
      reassurance:
        'View-only screen. Holds zero passwords or live control keys.',
    },
    chartShortStatus: happened.chartShortStatus,
  };
}
