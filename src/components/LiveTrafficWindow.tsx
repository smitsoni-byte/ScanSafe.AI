import type { LiveTrafficPacket } from '../lib/liveTrafficEngine';
import type { ReadOnlyProofSnapshot } from '../lib/proofBridgeService';

const TRAFFIC_CLASS_PLAIN: Record<LiveTrafficPacket['trafficClass'], string> = {
  PAYING_SESSION: 'Shopper',
  BOTNET_STUFFING: 'Login Bot',
  PROMPT_INJECTION: 'Hacker Trick',
  TOKEN_REPLAY: 'Stolen Key',
  RETRY_STORM: 'Retry Burst',
};

function getPlainStatusBadge(statusCode: LiveTrafficPacket['statusCode']): {
  label: 'OK' | 'Error' | 'Blocked';
  tone: string;
} {
  if (statusCode === 200) {
    return { label: 'OK', tone: 'text-[#21693a]' };
  }
  if (statusCode === 401 || statusCode === 403) {
    return { label: 'Blocked', tone: 'text-[#945806]' };
  }
  return { label: 'Error', tone: 'text-[#a63030]' };
}

interface LiveTrafficWindowProps {
  snapshot: ReadOnlyProofSnapshot;
  feedPaused: boolean;
  onToggleFeedPaused: () => void;
}

export function LiveTrafficWindow({
  snapshot,
  feedPaused,
  onToggleFeedPaused,
}: LiveTrafficWindowProps) {
  const { scenario, canary, livePackets } = snapshot;
  const isStale = scenario.id === 'S6';

  return (
    <section
      aria-label="Recent Live Activity"
      className="bg-[#faf9f5] border border-[#ddd6cc] rounded-[4px] p-4 sm:p-5 h-full flex flex-col justify-between min-w-0"
    >
      <div>
        <div className="flex items-center justify-between gap-2 pb-3 mb-3.5 border-b border-[#e8e2d9]">
          <div className="flex items-baseline gap-2 min-w-0">
            <h2 className="text-[16px] font-semibold tracking-[-0.015em] text-[#141413] whitespace-nowrap">
              Live Activity
            </h2>
            <span className="hidden sm:inline text-xs font-mono text-[#64615b] whitespace-nowrap">
              / Read-only feed
            </span>
          </div>

          <button
            type="button"
            data-testid="toggle-feed-poll"
            onClick={onToggleFeedPaused}
            className="px-3 py-1 bg-[#f3efe7] text-[#141413] border border-[#d6cfc4] rounded-[3px] text-xs font-medium cursor-pointer whitespace-nowrap shrink-0"
          >
            {feedPaused ? 'Resume Feed' : 'Pause Feed'}
          </button>
        </div>

        {/* Crisp 3-Cell Health Strip (unified light institutional surface, no dark terminal chrome) */}
        <div className="grid grid-cols-3 border border-[#e4ddd3] rounded-[3px] divide-x divide-[#e4ddd3] bg-[#f7f4ee] mb-3.5 tabular-nums">
          <div className="px-3 py-2">
            <div className="text-[11px] text-[#64615b]">
              {isStale ? 'Data Coverage' : 'Active Users'}
            </div>
            <div className="text-[15px] font-semibold text-[#141413] font-mono mt-0.5">
              {isStale
                ? `${canary.probesCount}%`
                : scenario.optionA.totalPayingSessions}
            </div>
          </div>

          <div className="px-3 py-2">
            <div className="text-[11px] text-[#64615b]">Success Rate</div>
            <div
              className={`text-[15px] font-semibold font-mono mt-0.5 ${
                canary.checkoutOkPct >= 98
                  ? 'text-[#21693a]'
                  : isStale
                  ? 'text-[#945806]'
                  : 'text-[#a63030]'
              }`}
            >
              {isStale ? 'No Data' : `${canary.checkoutOkPct.toFixed(1)}%`}
            </div>
          </div>

          <div className="px-3 py-2">
            <div className="text-[11px] text-[#64615b]">Response Time</div>
            <div
              className={`text-[15px] font-semibold font-mono mt-0.5 ${
                canary.p95Ms > 0 && canary.p95Ms <= 800
                  ? 'text-[#21693a]'
                  : isStale
                  ? 'text-[#945806]'
                  : 'text-[#a63030]'
              }`}
            >
              {canary.p95Ms > 0 ? `${canary.p95Ms}ms` : 'No Data'}
            </div>
          </div>
        </div>

        {/* Clean Structured Light Data Table */}
        <div className="border border-[#e4ddd3] rounded-[3px] min-w-0 overflow-hidden bg-[#faf9f5]">
          <table className="w-full text-left border-collapse font-mono text-[11px] tabular-nums">
            <thead>
              <tr className="bg-[#f3efe7] text-[#5c5953] border-b border-[#e4ddd3] text-[10.5px] font-sans font-medium">
                <th className="hidden sm:table-cell py-2 px-3">Time</th>
                <th className="py-2 px-2.5 sm:px-3">Page / Action</th>
                <th className="py-2 px-2 sm:px-3">Type</th>
                <th className="py-2 px-2.5 sm:px-3 text-right">Result</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#ece7df]">
              {livePackets.slice(0, 5).map((pkt) => {
                const status = getPlainStatusBadge(pkt.statusCode);
                const isShopper = pkt.trafficClass === 'PAYING_SESSION';
                return (
                  <tr key={pkt.id}>
                    <td className="hidden sm:table-cell py-2.5 px-3 text-[#64615b] whitespace-nowrap">
                      {pkt.timestamp}
                    </td>
                    <td className="py-2.5 px-2.5 sm:px-3 text-[#141413]">
                      <div className="truncate max-w-[160px] sm:max-w-[220px]">
                        {pkt.method} {pkt.endpoint}
                      </div>
                      <div className="sm:hidden text-[9.5px] text-[#64615b] mt-0.5">
                        {pkt.timestamp} / {pkt.latencyMs}ms
                      </div>
                    </td>
                    <td className="py-2.5 px-2 sm:px-3 whitespace-nowrap">
                      <span
                        className={`text-[11px] font-sans font-medium ${
                          isShopper ? 'text-[#3d3d3a]' : 'text-[#945806]'
                        }`}
                      >
                        {TRAFFIC_CLASS_PLAIN[pkt.trafficClass]}
                      </span>
                    </td>
                    <td className="py-2.5 px-2.5 sm:px-3 text-right whitespace-nowrap">
                      <span
                        className={`font-sans font-semibold text-[11px] ${status.tone}`}
                      >
                        {status.label}
                      </span>
                      <span className="hidden sm:inline text-[#64615b] ml-1.5 text-[10px]">
                        {pkt.latencyMs}ms
                      </span>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      </div>

      <div className="mt-3 pt-2.5 border-t border-[#e8e2d9] flex flex-wrap items-center justify-between gap-2 text-[11px] text-[#64615b]">
        <span>Live request stream in view-only mode</span>
        <span className="font-mono text-[10.5px] text-[#21693a]">
          0 control keys in browser
        </span>
      </div>
    </section>
  );
}
