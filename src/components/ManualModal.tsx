import { useEffect } from 'react';
import { triggerSceneSafeManualPdfDownload } from '../lib/manualPdfGenerator';

interface ManualModalProps {
  open: boolean;
  pdfBlobUrl: string;
  onClose: () => void;
}

export function ManualModal({ open, pdfBlobUrl, onClose }: ManualModalProps) {
  useEffect(() => {
    if (!open) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') onClose();
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [open, onClose]);

  if (!open) return null;

  return (
    <div
      role="dialog"
      aria-modal="true"
      aria-labelledby="manual-modal-title"
      className="fixed inset-0 z-50 bg-[#141413]/50 flex items-center justify-center p-4"
      onClick={onClose}
    >
      <div
        className="bg-[#faf9f5] border border-[#ddd6cc] rounded-[4px] max-w-xl w-full max-h-[86vh] flex flex-col overflow-hidden"
        onClick={(e) => e.stopPropagation()}
      >
        <div className="flex items-center justify-between px-5 py-4 border-b border-[#e4ddd3]">
          <div>
            <h2
              id="manual-modal-title"
              className="text-[18px] font-semibold tracking-[-0.02em] text-[#141413]"
            >
              How SceneSafe Works
            </h2>
            <p className="text-xs text-[#64615b] mt-0.5">
              Plain-English guide and TrueForge companion workflow
            </p>
          </div>
          <button
            type="button"
            onClick={onClose}
            aria-label="Close How It Works guide"
            className="px-2.5 py-1 border border-[#d6cfc4] bg-[#faf9f5] text-[#141413] rounded-[3px] text-xs font-medium cursor-pointer"
          >
            Close
          </button>
        </div>

        <div className="p-5 overflow-y-auto space-y-5 text-[13px] leading-relaxed text-[#3d3d3a]">
          <div className="bg-[#f3efe7] border border-[#ddd6cc] rounded-[3px] p-4">
            <h3 className="text-xs font-semibold uppercase tracking-[0.05em] text-[#141413] mb-2.5">
              In Plain English
            </h3>
            <ol className="space-y-2 text-[#252523]">
              <li className="flex gap-2">
                <span className="font-mono text-xs text-[#a9583e] font-semibold shrink-0">
                  1.
                </span>
                <span>
                  <strong className="font-medium text-[#141413]">
                    Checks before anything changes:
                  </strong>{' '}
                  SceneSafe tests proposed incident fixes against real traffic so
                  a buggy update or hacker trick never harms paying customers.
                </span>
              </li>
              <li className="flex gap-2">
                <span className="font-mono text-xs text-[#a9583e] font-semibold shrink-0">
                  2.
                </span>
                <span>
                  <strong className="font-medium text-[#141413]">
                    AI can never act alone:
                  </strong>{' '}
                  Every live change requires two separate human sign-offs: an
                  offline security key plus team approval inside TrueForge.
                </span>
              </li>
              <li className="flex gap-2">
                <span className="font-mono text-xs text-[#a9583e] font-semibold shrink-0">
                  3.
                </span>
                <span>
                  <strong className="font-medium text-[#141413]">
                    Strictly view-only monitor:
                  </strong>{' '}
                  This screen holds zero passwords, tokens, or live control keys.
                  Select any of the 5 incident tabs at the top or open the
                  Technical Proof drawer below for live cryptographic reports.
                </span>
              </li>
            </ol>
          </div>

          <div>
            <h3 className="text-xs font-semibold uppercase tracking-[0.05em] text-[#141413] mb-1">
              Companion Boundary with TrueForge
            </h3>
            <p>
              All AI incident turns and Gate 2 approvals stay inside the{' '}
              <strong className="font-medium text-[#141413]">
                TrueForge Chat UI
              </strong>
              . This interface runs beside it as a strictly read-only proof
              cockpit backed by GET-only endpoints (mutating HTTP methods return
              HTTP 405).
            </p>
          </div>

          <div>
            <h3 className="text-xs font-semibold uppercase tracking-[0.05em] text-[#141413] mb-1">
              Two-Gate Human Safety Lock
            </h3>
            <p>
              <strong className="font-medium text-[#141413]">Gate 1</strong>{' '}
              requires a short-lived Ed25519 receipt signed out-of-band on an
              operator terminal and bound to the exact plan_hash.{' '}
              <strong className="font-medium text-[#141413]">Gate 2</strong>{' '}
              pauses in TrueForge Chat UI for explicit human approval. Missing
              or mismatched keys are rejected with HTTP 403 (0 mutations).
            </p>
          </div>

          <div>
            <h3 className="text-xs font-semibold uppercase tracking-[0.05em] text-[#141413] mb-1">
              Live Cryptographic Verification
            </h3>
            <p>
              Open{' '}
              <strong className="font-medium text-[#141413]">
                Technical Proof &amp; Crypto Logs
              </strong>{' '}
              to query all 7 Ed25519 vault checks from /api/proof/report,
              inspect the complete SQLite SHA-256 audit ledger from
              /api/proof/audit, inspect the connected scenesafe.db index, or
              export the signed JSON proof bundle.
            </p>
          </div>
        </div>

        <div className="px-5 py-3.5 bg-[#f3efe7] border-t border-[#e4ddd3] flex items-center justify-between gap-3">
          <span className="text-[11px] font-mono text-[#64615b]">
            SceneSafe Read-Only Proof Cockpit
          </span>
          <div className="flex items-center gap-2">
            <button
              type="button"
              onClick={onClose}
              className="px-3.5 py-1.5 bg-[#faf9f5] text-[#141413] border border-[#d6cfc4] rounded-[3px] text-xs font-medium cursor-pointer"
            >
              Close
            </button>
            <a
              href={pdfBlobUrl || '#'}
              download="SceneSafe_User_Manual.pdf"
              data-testid="modal-download-pdf"
              onClick={(e) => {
                if (!pdfBlobUrl) {
                  e.preventDefault();
                  triggerSceneSafeManualPdfDownload();
                }
              }}
              className="px-3.5 py-1.5 bg-[#cc785c] text-[#ffffff] rounded-[3px] text-xs font-medium cursor-pointer"
            >
              Download PDF
            </a>
          </div>
        </div>
      </div>
    </div>
  );
}
