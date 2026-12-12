import type { IncomingAttackFeedItem } from '../lib/liveTrafficEngine';
import type { VaultCryptographicProof } from '../lib/proofBridgeService';

interface InterceptedPayloadsCardProps {
  incomingAttacks: IncomingAttackFeedItem[];
  vaultProof?: VaultCryptographicProof;
}

export function InterceptedPayloadsCard({
  incomingAttacks,
  vaultProof,
}: InterceptedPayloadsCardProps) {
  const allClean =
    incomingAttacks.length > 0 &&
    incomingAttacks.every(
      (atk) => atk.severity === 'SAFE' || atk.verdict === 'VERIFIED_CLEAN'
    );

  return (
    <section
      aria-label="Quarantined Payloads and Vault Inspection"
      className="bg-[#f7f4ee] border border-[#ddd6cc] rounded-[4px] p-4 sm:p-5 min-w-0"
    >
      <div className="flex flex-wrap items-baseline justify-between gap-x-3 gap-y-1 pb-3 mb-3.5 border-b border-[#e4ddd3]">
        <div className="flex flex-wrap items-baseline gap-x-2 gap-y-0.5 min-w-0">
          <h3 className="text-[15px] font-semibold text-[#141413]">
            {allClean ? 'Verified Log Vault' : 'Quarantined Payloads'}
          </h3>
          <span className="text-xs font-mono text-[#64615b]">
            scenesafe-ro :8201
          </span>
        </div>

        <span
          className={`font-mono text-[11px] font-medium shrink-0 ${
            allClean ? 'text-[#21693a]' : 'text-[#64615b]'
          }`}
        >
          {allClean ? '0 hidden threats found' : 'Stripped before AI reads logs'}
        </span>
      </div>

      {vaultProof && (
        <div className="mb-3 px-3 py-2 bg-[#faf9f5] border border-[#e4ddd3] rounded-[3px] font-mono text-[11px] text-[#3d3d3a] flex flex-wrap gap-x-4 gap-y-1">
          <span className="break-all">
            <strong className="text-[#141413] font-medium">kid:</strong>{' '}
            {vaultProof.signerKid}
          </span>
          <span className="break-all">
            <strong className="text-[#141413] font-medium">raw_sha256:</strong>{' '}
            {vaultProof.rawSha256.slice(0, 24)}...
          </span>
          <span>
            <strong className="text-[#141413] font-medium">checks:</strong>{' '}
            <span className="text-[#21693a]">
              {vaultProof.checksPassed}/{vaultProof.checksTotal} Ed25519 OK
            </span>
          </span>
        </div>
      )}

      <div className="space-y-2.5">
        {incomingAttacks.map((atk) => {
          const isSafe =
            atk.severity === 'SAFE' || atk.verdict === 'VERIFIED_CLEAN';
          const isWarning = atk.verdict === 'RATE_LIMITED';

          const cardBorder = isSafe
            ? 'border-[#c4decb] bg-[#f4faf6]'
            : 'border-[#e4ddd3] bg-[#faf9f5]';
          const badgeTone = isSafe
            ? 'text-[#21693a]'
            : isWarning
            ? 'text-[#945806]'
            : 'text-[#a63030]';

          const severityLabel = isSafe ? 'ALL SAFE' : atk.severity;
          const verdictLabel = isSafe ? 'VERIFIED' : atk.verdict;

          return (
            <div
              key={atk.id}
              data-testid={isSafe ? 'vault-clean-item' : 'quarantined-payload-item'}
              className={`border rounded-[3px] p-3 ${cardBorder}`}
            >
              <div className="flex flex-wrap items-start justify-between gap-2">
                <div className="flex flex-wrap items-baseline gap-x-2 gap-y-0.5 min-w-0 flex-1">
                  <span
                    className={`text-[11px] font-mono font-semibold shrink-0 ${badgeTone}`}
                  >
                    {severityLabel}
                  </span>
                  <span className="text-[13px] font-medium text-[#141413] break-words">
                    {atk.attackType}
                  </span>
                </div>

                <div className="flex items-center gap-2 font-mono text-[11px] tabular-nums shrink-0">
                  <span className="text-[#64615b]">
                    {isSafe ? (
                      <>
                        <strong className="text-[#141413]">
                          {atk.hitCount.toLocaleString()}
                        </strong>{' '}
                        entries
                      </>
                    ) : (
                      <>
                        x<strong className="text-[#141413]">{atk.hitCount}</strong>
                      </>
                    )}
                  </span>
                  <span className={`text-[10.5px] font-semibold ${badgeTone}`}>
                    {verdictLabel}
                  </span>
                </div>
              </div>

              <div className="mt-2 pt-2 border-t border-[#e4ddd3] flex flex-col sm:flex-row sm:items-start gap-1.5 sm:gap-3 font-mono text-[11px]">
                <span className="text-[#64615b] shrink-0 break-all">
                  {atk.source}
                </span>
                <span className="text-[#3d3d3a] break-words min-w-0 flex-1 leading-relaxed">
                  {atk.payloadPreview}
                </span>
              </div>
            </div>
          );
        })}
      </div>
    </section>
  );
}
