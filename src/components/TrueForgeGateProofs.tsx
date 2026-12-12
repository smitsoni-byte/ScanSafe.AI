import type { AuditChainRow } from '../lib/scenesafeEngine';
import type { ScenarioId } from '../lib/liveTrafficEngine';
import type { ReadOnlyProofSnapshot } from '../lib/proofBridgeService';

const SHORT_OPTION_LABELS: Record<
  ScenarioId,
  { optA: string; optB: string }
> = {
  S1: { optA: 'Option A: Rollback', optB: 'Option B: IP Ban' },
  S2: { optA: 'Option A: /32 Block', optB: 'Option B: Global Limit' },
  S3: { optA: 'Option A: Rate Limit', optB: 'Option B: IP Ban' },
  D3: { optA: 'Option A: Rollback', optB: 'Option B: IP Ban' },
  S6: { optA: 'Option A: Abstain', optB: 'Option B: Blind Action' },
};

interface TrueForgeGateProofsProps {
  snapshot: ReadOnlyProofSnapshot;
  fullAuditRows?: AuditChainRow[];
}

export function TrueForgeGateProofs({
  snapshot,
  fullAuditRows,
}: TrueForgeGateProofsProps) {
  const { scenario, gateProof, canary, auditRows, auditChainVerified } = snapshot;
  const optLabels = SHORT_OPTION_LABELS[scenario.id];
  const rowsToRender =
    fullAuditRows && fullAuditRows.length > 0 ? fullAuditRows : auditRows;

  return (
    <section
      aria-label="TrueForge Gate Proofs and Audit Chain"
      className="bg-[#faf9f5] border border-[#ddd6cc] rounded-[4px] p-4 sm:p-5 flex flex-col justify-between min-w-0"
    >
      <div>
        <div className="flex flex-wrap items-baseline justify-between gap-x-3 gap-y-1 pb-3 mb-3.5 border-b border-[#e8e2d9]">
          <div className="flex flex-wrap items-baseline gap-x-2 gap-y-0.5 min-w-0">
            <h3 className="text-[15px] font-semibold text-[#141413]">
              TrueForge Gate Proofs
            </h3>
            <span className="text-xs font-mono text-[#64615b]">
              scenesafe-ro :8201 / scenesafe-act :8202
            </span>
          </div>

          <span
            data-testid="gate-proof-status"
            className={`font-mono text-[11px] font-medium shrink-0 ${
              gateProof.gate2State === 'ABSTAIN_LOCKED'
                ? 'text-[#945806]'
                : 'text-[#a9583e]'
            }`}
          >
            {gateProof.gate2State === 'ABSTAIN_LOCKED'
              ? 'Abstain: 0/0 budget'
              : 'Approvals in TrueForge Chat'}
          </span>
        </div>

        {/* Plan Hash & Tool Binding */}
        <div className="mb-3 px-3 py-2 bg-[#f7f4ee] border border-[#e4ddd3] rounded-[3px] font-mono text-[11px] text-[#3d3d3a] flex flex-wrap items-center justify-between gap-2">
          <span className="break-all">
            <strong className="text-[#141413] font-medium">plan_hash:</strong>{' '}
            {scenario.planHash}
          </span>
          <span className="break-words text-[#64615b]">
            tool:{' '}
            <strong className="text-[#141413] font-medium">
              {scenario.proposedToolCall}
            </strong>
          </span>
        </div>

        {/* Counterfactual Wilson 95% UB Matrix */}
        <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5 mb-3.5 font-mono text-[11px] tabular-nums">
          <div className="bg-[#f4faf6] border border-[#c4decb] rounded-[3px] px-3 py-2 flex flex-wrap items-center justify-between gap-2">
            <span className="font-sans font-medium text-xs text-[#141413]">
              {optLabels.optA}
            </span>
            <span className="font-semibold text-[#21693a]">
              {scenario.optionA.harmedSessions}/{scenario.optionA.totalPayingSessions} | Wilson 95% UB{' '}
              {scenario.optionA.wilson95UpperBoundPct.toFixed(2)}% PASS
            </span>
          </div>

          <div className="bg-[#f9ece9] border border-[#e2bdb6] rounded-[3px] px-3 py-2 flex flex-wrap items-center justify-between gap-2">
            <span className="font-sans font-medium text-xs text-[#3d3d3a]">
              {optLabels.optB}
            </span>
            <span className="font-semibold text-[#a63030]">
              {scenario.optionB.harmedSessions}/{scenario.optionB.totalPayingSessions} | Wilson 95% UB{' '}
              {scenario.optionB.wilson95UpperBoundPct.toFixed(1)}% FAIL
            </span>
          </div>
        </div>

        {/* Read-Only 3-Bay Observed Verification Matrix */}
        <div className="mb-4">
          <div className="grid grid-cols-1 sm:grid-cols-3 border border-[#e4ddd3] rounded-[3px] bg-[#faf9f5] divide-y sm:divide-y-0 sm:divide-x divide-[#e4ddd3]">
            <div className="p-3 flex flex-col justify-between min-w-0">
              <div>
                <div className="flex items-center justify-between gap-1">
                  <span className="text-xs font-medium text-[#141413]">
                    Gate 1: Ed25519
                  </span>
                  <span className="font-mono text-[10px] font-semibold text-[#945806]">
                    {gateProof.gate1State === 'ABSTAIN_LOCKED' ? 'ABSTAIN' : 'LOCKED'}
                  </span>
                </div>
                <div className="font-mono text-[11px] text-[#64615b] mt-1.5 break-all">
                  {gateProof.gate1BindingHash.slice(0, 20)}
                </div>
              </div>
              <div className="mt-2.5 pt-2 border-t border-[#ece7df] font-mono text-[10px] text-[#64615b] break-all">
                kid={gateProof.gate1KeyId} (OOB signer only)
              </div>
            </div>

            <div className="p-3 flex flex-col justify-between bg-[#f7f4ee] min-w-0">
              <div>
                <div className="flex items-center justify-between gap-1">
                  <span className="text-xs font-medium text-[#141413]">
                    Gate 2: Approval
                  </span>
                  <span className="font-mono text-[10px] font-semibold text-[#3d3d3a]">
                    {gateProof.gate2State === 'ABSTAIN_LOCKED' ? 'LOCKED' : 'PAUSED'}
                  </span>
                </div>
                <div className="font-mono text-[11px] text-[#64615b] mt-1.5 break-words">
                  TrueForge Chat UI (external)
                </div>
              </div>
              <div className="mt-2.5 pt-2 border-t border-[#e4ddd3] font-mono text-[10px] text-[#64615b] break-words">
                scenesafe-act :8202 (observe-only)
              </div>
            </div>

            <div className="p-3 flex flex-col justify-between min-w-0">
              <div>
                <div className="flex items-center justify-between gap-1">
                  <span className="text-xs font-medium text-[#141413]">
                    Target: Canary
                  </span>
                  <span className="font-mono text-[11px] font-semibold text-[#141413] tabular-nums">
                    {gateProof.mutationsUsed}/{gateProof.mutationsBudget}
                  </span>
                </div>
                <div className="font-mono text-[11px] text-[#64615b] mt-1.5 break-words">
                  {scenario.currentDeployment} ({canary.rate5xxPct}% 5xx)
                </div>
              </div>
              <div className="mt-2.5 pt-2 border-t border-[#ece7df] font-mono text-[10px] font-semibold text-[#3d3d3a] break-words">
                {canary.verdict}
              </div>
            </div>
          </div>

          {gateProof.lastRejection && (
            <div
              data-testid="gate-rejection-alert"
              className="mt-2.5 px-3 py-2 bg-[#f9ece9] border border-[#e2bdb6] rounded-[3px] text-[#a63030] font-mono text-[11px] flex flex-wrap items-center justify-between gap-2"
            >
              <span className="font-semibold break-words">
                {gateProof.lastRejection.error.startsWith('403')
                  ? gateProof.lastRejection.error
                  : `403: ${gateProof.lastRejection.error}`}
              </span>
              <span className="shrink-0 font-medium">mutations=0</span>
            </div>
          )}
        </div>
      </div>

      {/* Light-Surface Full Tamper-Evident Audit Ledger (Wired to GET /api/proof/audit) */}
      <div className="border border-[#ddd6cc] rounded-[3px] overflow-hidden bg-[#faf9f5]">
        <div className="px-3 py-2 bg-[#f3efe7] border-b border-[#ddd6cc] flex flex-wrap items-center justify-between gap-2 text-xs font-medium text-[#141413]">
          <span>Tamper-Evident Audit Chain</span>
          <span className="font-mono text-[11px] font-medium text-[#21693a]">
            audit_chain={auditChainVerified ? 'OK' : 'TAMPERED'} ({rowsToRender.length} rows)
          </span>
        </div>

        <div className="overflow-x-auto">
          <table
            data-testid="full-audit-chain-table"
            className="w-full text-left border-collapse font-mono text-[10.5px] tabular-nums"
          >
            <thead>
              <tr className="bg-[#faf9f5] border-b border-[#e4ddd3] text-[10px] font-sans font-medium text-[#64615b]">
                <th className="py-1.5 px-2.5">Seq</th>
                <th className="py-1.5 px-2.5">Event</th>
                <th className="py-1.5 px-2.5">Status</th>
                <th className="py-1.5 px-2.5 text-right">Hash Link</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#ece7df]">
              {rowsToRender.map((row) => (
                <tr key={row.seq}>
                  <td className="py-2 px-2.5 font-medium text-[#141413] whitespace-nowrap">
                    #{row.seq}
                  </td>
                  <td className="py-2 px-2.5 text-[#3d3d3a] break-words">
                    {row.event.split('(')[0]}
                  </td>
                  <td
                    className={`py-2 px-2.5 font-medium whitespace-nowrap ${
                      row.status === '403_REJECTED'
                        ? 'text-[#a63030]'
                        : row.status === 'QUARANTINED' || row.status === 'ABSTAIN'
                        ? 'text-[#945806]'
                        : 'text-[#21693a]'
                    }`}
                  >
                    {row.status}
                  </td>
                  <td className="py-2 px-2.5 text-right text-[#64615b] whitespace-nowrap">
                    {row.prevHash.slice(0, 6)} /{' '}
                    <strong className="text-[#141413] font-medium">
                      {row.rowHash.slice(0, 6)}
                    </strong>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </section>
  );
}
