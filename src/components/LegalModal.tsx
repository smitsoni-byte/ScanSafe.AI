import { useEffect } from 'react';

export type LegalDocType = 'terms' | 'privacy' | null;

interface LegalModalProps {
  doc: LegalDocType;
  onClose: () => void;
}

export function LegalModal({ doc, onClose }: LegalModalProps) {
  useEffect(() => {
    if (!doc) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') onClose();
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [doc, onClose]);

  if (!doc) return null;

  const isTerms = doc === 'terms';

  return (
    <div
      role="dialog"
      aria-modal="true"
      aria-labelledby="legal-modal-title"
      className="fixed inset-0 z-50 bg-[#141413]/50 flex items-center justify-center p-4"
      onClick={onClose}
    >
      <div
        className="bg-[#faf9f5] border border-[#ddd6cc] rounded-[4px] max-w-xl w-full max-h-[84vh] flex flex-col overflow-hidden"
        onClick={(e) => e.stopPropagation()}
      >
        <div className="flex items-center justify-between px-5 py-4 border-b border-[#e4ddd3]">
          <div>
            <h2
              id="legal-modal-title"
              className="text-[18px] font-semibold tracking-[-0.02em] text-[#141413]"
            >
              {isTerms ? 'Terms of Service' : 'Privacy Policy'}
            </h2>
            <p className="text-xs text-[#64615b] mt-0.5">
              SceneSafe Read-Only Proof Cockpit (Effective 2026)
            </p>
          </div>
          <button
            type="button"
            onClick={onClose}
            className="px-2.5 py-1 border border-[#d6cfc4] bg-[#faf9f5] text-[#141413] rounded-[3px] text-xs font-medium cursor-pointer"
          >
            Close
          </button>
        </div>

        <div className="p-5 overflow-y-auto space-y-4 text-[13px] leading-relaxed text-[#3d3d3a]">
          {isTerms ? (
            <>
              <div>
                <h3 className="text-xs font-semibold uppercase tracking-[0.05em] text-[#141413] mb-1">
                  1. Read-Only Operational Scope
                </h3>
                <p>
                  SceneSafe is provided strictly as a read-only verification and
                  audit companion alongside the TrueForge Chat UI. This web
                  interface cannot execute deployments, modify firewall rules,
                  or approve incident remediation actions. All mutating HTTP
                  requests to the local proof bridge are rejected with HTTP 405.
                </p>
              </div>
              <div>
                <h3 className="text-xs font-semibold uppercase tracking-[0.05em] text-[#141413] mb-1">
                  2. Operator Responsibility
                </h3>
                <p>
                  Operators remain solely responsible for reviewing incident
                  evidence, signing Gate 1 Ed25519 receipts out-of-band, and
                  granting or denying Gate 2 execution approvals inside
                  TrueForge. Cryptographic verification indicators reflect the
                  state of the connected read-only vault at the time of inspection.
                </p>
              </div>
              <div>
                <h3 className="text-xs font-semibold uppercase tracking-[0.05em] text-[#141413] mb-1">
                  3. Security Boundary and Availability
                </h3>
                <p>
                  No private signing keys, actuation tokens, or administrative
                  credentials may be mounted in the browser client. Exported
                  JSON proof reports and PDF manuals are generated locally for
                  internal audit and compliance review.
                </p>
              </div>
            </>
          ) : (
            <>
              <div>
                <h3 className="text-xs font-semibold uppercase tracking-[0.05em] text-[#141413] mb-1">
                  1. Zero Browser Credential Storage
                </h3>
                <p>
                  SceneSafe does not store API tokens, passwords, signing keys,
                  or authentication cookies in browser storage. Optional
                  read-only upstream credentials remain strictly in server
                  process environment memory and are filtered before any JSON
                  response is serialized.
                </p>
              </div>
              <div>
                <h3 className="text-xs font-semibold uppercase tracking-[0.05em] text-[#141413] mb-1">
                  2. Incident Log Sanitization
                </h3>
                <p>
                  Raw operational logs ingested by the backend are verified via
                  SHA-256 digests and sanitized before display to strip ANSI
                  control sequences, bidirectional overrides, and hostile
                  instruction strings. Only aggregated traffic metrics, public
                  key identifiers, and sanitized excerpts are surfaced in the
                  browser.
                </p>
              </div>
              <div>
                <h3 className="text-xs font-semibold uppercase tracking-[0.05em] text-[#141413] mb-1">
                  3. Telemetry and Third-Party Tracking
                </h3>
                <p>
                  This cockpit collects zero third-party behavioral analytics,
                  advertising pixels, or external session recordings. All proof
                  polling communicates solely with the local read-only bridge
                  hosted on the same origin.
                </p>
              </div>
            </>
          )}
        </div>

        <div className="px-5 py-3.5 bg-[#f3efe7] border-t border-[#e4ddd3] flex items-center justify-between gap-2">
          <span className="text-[11px] font-mono text-[#64615b]">
            SceneSafe Security Documentation
          </span>
          <button
            type="button"
            onClick={onClose}
            className="px-3.5 py-1.5 bg-[#141413] text-[#faf9f5] rounded-[3px] text-xs font-medium cursor-pointer"
          >
            Done
          </button>
        </div>
      </div>
    </div>
  );
}
