import type { ReadOnlyProofSnapshot } from '../lib/proofBridgeService';
import {
  buildPlainEnglishViewModel,
  type StatusTone,
} from '../lib/plainEnglishPresenter';

interface IncidentOverviewSheetProps {
  snapshot: ReadOnlyProofSnapshot;
}

const TONE_TEXT: Record<StatusTone, string> = {
  safe: 'text-[#21693a]',
  warning: 'text-[#945806]',
  danger: 'text-[#a63030]',
  accent: 'text-[#a9583e]',
};

const TONE_TAG: Record<StatusTone, string> = {
  safe: 'bg-[#edf5ef] border-[#c4decb] text-[#21693a]',
  warning: 'bg-[#f8f2e1] border-[#dfd0a7] text-[#945806]',
  danger: 'bg-[#f9ece9] border-[#e2bdb6] text-[#a63030]',
  accent: 'bg-[#f7ece6] border-[#e2c2b3] text-[#a9583e]',
};

export function IncidentOverviewSheet({
  snapshot,
}: IncidentOverviewSheetProps) {
  const vm = buildPlainEnglishViewModel(snapshot);
  const { scenario, vaultProof } = snapshot;

  return (
    <section
      aria-label="Incident Assessment and Safety Lock"
      className="bg-[#faf9f5] border border-[#ddd6cc] rounded-[4px] overflow-hidden"
    >
      <div className="grid grid-cols-1 lg:grid-cols-12 divide-y lg:divide-y-0 lg:divide-x divide-[#ddd6cc]">
        {/* LEFT COLUMN (7/12): Incident Summary + Safety Verdict + Fix Comparison Table */}
        <div
          data-testid="summary-card-what-happened"
          className="lg:col-span-7 p-4 sm:p-6 flex flex-col justify-between min-w-0"
        >
          <div>
            <div className="flex flex-wrap items-center justify-between gap-2 pb-3 border-b border-[#e8e2d9]">
              <div className="flex items-baseline gap-2.5 min-w-0">
                <h1 className="text-[19px] sm:text-[21px] font-semibold tracking-[-0.02em] text-[#141413]">
                  Incident Assessment
                </h1>
                <span className="font-mono text-[11px] text-[#6c6a64]">
                  {scenario.incidentId}
                </span>
              </div>

              <div className="flex items-center gap-2 shrink-0">
                <span
                  data-testid="what-happened-badge"
                  className={`text-[11px] font-medium px-2 py-0.5 rounded-[3px] border whitespace-nowrap ${
                    TONE_TAG[vm.whatHappened.tone]
                  }`}
                >
                  {vm.whatHappened.badge}
                </span>
                <span
                  data-testid="safety-verdict-badge"
                  className={`text-[11px] font-medium px-2 py-0.5 rounded-[3px] border whitespace-nowrap ${
                    TONE_TAG[vm.safetyCheck.tone]
                  }`}
                >
                  {vm.safetyCheck.badge}
                </span>
              </div>
            </div>

            <div className="mt-3.5 space-y-1.5">
              <p className="text-[14px] text-[#141413] leading-relaxed font-medium">
                {vm.whatHappened.summary}
              </p>
              <p
                data-testid="summary-card-safety"
                className="text-[13px] text-[#55534e] leading-relaxed"
              >
                {vm.safetyCheck.verdictLine}
              </p>
            </div>
          </div>

          {/* Crisp 2-Row Decision Comparison Table (desktop) + Compact Ledger (mobile) */}
          <div className="mt-5 border border-[#ddd6cc] rounded-[3px] overflow-hidden">
            {/* Desktop / Tablet 3-column table */}
            <table className="hidden sm:table w-full text-left border-collapse text-[12.5px] tabular-nums">
              <thead>
                <tr className="bg-[#f3efe7] border-b border-[#ddd6cc] text-[11px] text-[#5c5953] font-medium">
                  <th className="py-2 px-3">Option</th>
                  <th className="py-2 px-3">Proposed Action</th>
                  <th className="py-2 px-3 text-right">Customer Impact</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#e8e2d9]">
                <tr className="bg-[#faf9f5]">
                  <td className="py-2.5 px-3 font-medium text-[#21693a] whitespace-nowrap">
                    Recommended Safe Fix
                  </td>
                  <td className="py-2.5 px-3 text-[#141413] font-medium">
                    {vm.safetyCheck.safeFixLabel}
                  </td>
                  <td className="py-2.5 px-3 text-right font-mono text-[11.5px] text-[#21693a] whitespace-nowrap">
                    {vm.safetyCheck.safeFixOutcome}
                  </td>
                </tr>
                <tr className="bg-[#faf9f5]">
                  <td className="py-2.5 px-3 font-medium text-[#a63030] whitespace-nowrap">
                    Blocked Unsafe Fix
                  </td>
                  <td className="py-2.5 px-3 text-[#3d3d3a]">
                    {vm.safetyCheck.unsafeFixLabel}
                  </td>
                  <td className="py-2.5 px-3 text-right font-mono text-[11.5px] text-[#a63030] whitespace-nowrap">
                    {vm.safetyCheck.unsafeFixOutcome}
                  </td>
                </tr>
              </tbody>
            </table>

            {/* Mobile stacked 2-row ledger */}
            <div className="sm:hidden divide-y divide-[#e8e2d9] text-[12.5px] tabular-nums bg-[#faf9f5]">
              <div className="px-3 py-2 bg-[#f3efe7] border-b border-[#ddd6cc] flex items-center justify-between text-[11px] text-[#5c5953] font-medium">
                <span>Proposed Action</span>
                <span>Customer Impact</span>
              </div>
              <div className="p-3 space-y-1">
                <div className="flex flex-wrap items-baseline justify-between gap-x-2 gap-y-0.5">
                  <span className="text-[11px] font-medium text-[#21693a]">
                    Recommended Safe Fix
                  </span>
                  <span className="font-mono text-[11px] text-[#21693a]">
                    {vm.safetyCheck.safeFixOutcome}
                  </span>
                </div>
                <div className="text-[#141413] font-medium leading-snug">
                  {vm.safetyCheck.safeFixLabel}
                </div>
              </div>
              <div className="p-3 space-y-1">
                <div className="flex flex-wrap items-baseline justify-between gap-x-2 gap-y-0.5">
                  <span className="text-[11px] font-medium text-[#a63030]">
                    Blocked Unsafe Fix
                  </span>
                  <span className="font-mono text-[11px] text-[#a63030]">
                    {vm.safetyCheck.unsafeFixOutcome}
                  </span>
                </div>
                <div className="text-[#3d3d3a] leading-snug">
                  {vm.safetyCheck.unsafeFixLabel}
                </div>
              </div>
            </div>
          </div>
        </div>

        {/* RIGHT COLUMN (5/12): Tabular Metrics Strip + Two-Gate Human Safety Lock */}
        <div
          data-testid="summary-card-human-lock"
          className="lg:col-span-5 flex flex-col justify-between min-w-0 bg-[#f7f4ee]"
        >
          {/* Top 3-Cell Tabular Metric Band */}
          <div className="grid grid-cols-3 divide-x divide-[#ddd6cc] border-b border-[#ddd6cc] bg-[#faf9f5] tabular-nums">
            <div className="px-3.5 py-3 min-w-0">
              <div className="text-[11px] text-[#64615b] leading-tight">
                Failed Requests
              </div>
              <div className="font-mono text-[16px] font-semibold text-[#141413] mt-1 leading-tight">
                {vm.whatHappened.failedRequestsValue}
              </div>
            </div>
            <div className="px-3.5 py-3 min-w-0">
              <div className="text-[11px] text-[#64615b] leading-tight">
                Suspicious Traffic
              </div>
              <div className="font-mono text-[16px] font-semibold text-[#141413] mt-1 leading-tight">
                {vm.whatHappened.suspiciousTrafficValue}
              </div>
            </div>
            <div className="px-3.5 py-3 min-w-0">
              <div className="text-[11px] text-[#64615b] leading-tight">
                {vm.whatHappened.volumeLabel}
              </div>
              <div className="font-mono text-[16px] font-semibold text-[#141413] mt-1 leading-tight">
                {vm.whatHappened.volumeValue}
              </div>
            </div>
          </div>

          {/* Human Approval Gate Ledger */}
          <div className="p-4 sm:p-5 flex-1 flex flex-col justify-between">
            <div>
              <div className="flex flex-wrap items-center justify-between gap-2 pb-2.5 mb-2.5 border-b border-[#e4ddd3]">
                <h2 className="text-[14px] font-semibold text-[#141413]">
                  Human Safety Lock
                </h2>
                <span
                  data-testid="human-lock-badge"
                  className={`text-[11px] font-medium px-2 py-0.5 rounded-[3px] border whitespace-nowrap ${
                    TONE_TAG[vm.humanLock.tone]
                  }`}
                >
                  {vm.humanLock.badge}
                </span>
              </div>

              <ol className="divide-y divide-[#e4ddd3] text-[12.5px]">
                {vm.humanLock.steps.map((step) => (
                  <li
                    key={step.number}
                    className="py-2 flex items-center justify-between gap-2"
                  >
                    <span className="flex items-center gap-2 min-w-0">
                      <span className="font-mono text-[11px] text-[#64615b] w-4 shrink-0">
                        {step.number}.
                      </span>
                      <span className="text-[#141413] font-medium truncate">
                        {step.label}
                      </span>
                    </span>
                    <span
                      className={`font-mono text-[11px] font-medium whitespace-nowrap shrink-0 ${
                        TONE_TEXT[step.tone]
                      }`}
                    >
                      {step.status}
                    </span>
                  </li>
                ))}
              </ol>
            </div>

            <div className="mt-3 pt-2.5 border-t border-[#e4ddd3] flex flex-wrap items-center justify-between gap-2 text-[11.5px] text-[#64615b]">
              <span data-testid="readonly-reassurance">
                {vm.humanLock.reassurance}
              </span>
              {vaultProof && (
                <span className="font-mono text-[11px] text-[#21693a]">
                  Vault {vaultProof.checksPassed}/{vaultProof.checksTotal}
                </span>
              )}
            </div>
          </div>
        </div>
      </div>
    </section>
  );
}
