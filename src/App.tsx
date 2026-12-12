/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 */

import { useState, useEffect, useRef } from 'react';
import type { ScenarioId } from './lib/liveTrafficEngine';
import {
  buildReadOnlyProofSnapshot,
  type ReadOnlyProofSnapshot,
} from './lib/proofBridgeService';
import {
  buildPlainEnglishViewModel,
  SCENARIO_TABS,
} from './lib/plainEnglishPresenter';
import {
  createSceneSafeManualPdfBlobUrl,
  triggerSceneSafeManualPdfDownload,
} from './lib/manualPdfGenerator';
import { IncidentOverviewSheet } from './components/IncidentOverviewSheet';
import { TelemetryPanel } from './components/TelemetryPanel';
import { LiveTrafficWindow } from './components/LiveTrafficWindow';
import { TechnicalProofDrawer } from './components/TechnicalProofDrawer';
import { ManualModal } from './components/ManualModal';
import { LegalModal, type LegalDocType } from './components/LegalModal';
import { SceneSafeLogo } from './components/SceneSafeLogo';

function ProofLoadingSkeleton() {
  return (
    <div
      data-testid="proof-loading-skeleton"
      aria-label="Loading verified incident snapshot"
      className="space-y-4"
    >
      <div className="bg-[#faf9f5] border border-[#ddd6cc] rounded-[4px] grid grid-cols-1 lg:grid-cols-12 divide-y lg:divide-y-0 lg:divide-x divide-[#ddd6cc]">
        <div className="lg:col-span-7 p-5 space-y-4">
          <div className="h-5 w-48 bg-[#ebe5dc] rounded-[2px]" />
          <div className="h-3.5 w-full bg-[#ebe5dc] rounded-[2px]" />
          <div className="h-3.5 w-4/5 bg-[#ebe5dc] rounded-[2px]" />
          <div className="h-24 w-full bg-[#f3efe7] border border-[#e4ddd3] rounded-[3px]" />
        </div>
        <div className="lg:col-span-5 p-5 space-y-3 bg-[#f7f4ee]">
          <div className="grid grid-cols-3 gap-2">
            <div className="h-12 bg-[#ebe5dc] rounded-[2px]" />
            <div className="h-12 bg-[#ebe5dc] rounded-[2px]" />
            <div className="h-12 bg-[#ebe5dc] rounded-[2px]" />
          </div>
          <div className="h-28 w-full bg-[#ebe5dc]/70 rounded-[2px]" />
        </div>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        <div className="h-[340px] bg-[#f3efe7] border border-[#ddd6cc] rounded-[4px]" />
        <div className="h-[340px] bg-[#f3efe7] border border-[#ddd6cc] rounded-[4px]" />
      </div>
    </div>
  );
}

export default function App() {
  const [scenarioId, setScenarioId] = useState<ScenarioId>('S1');
  const [feedPaused, setFeedPaused] = useState<boolean>(false);
  const [manualOpen, setManualOpen] = useState<boolean>(false);
  const [legalDoc, setLegalDoc] = useState<LegalDocType>(null);
  const [pdfBlobUrl, setPdfBlobUrl] = useState<string>('');
  const [bridgeError, setBridgeError] = useState<string | null>(null);
  const [snapshot, setSnapshot] = useState<ReadOnlyProofSnapshot | null>(null);

  const tickRef = useRef<number>(0);

  useEffect(() => {
    const url = createSceneSafeManualPdfBlobUrl();
    setPdfBlobUrl(url);
    return () => {
      URL.revokeObjectURL(url);
    };
  }, []);

  // Poll strictly read-only GET /api/proof/snapshot from local bridge.
  // No tokens, credentials, or mutating HTTP verbs ever leave the browser.
  useEffect(() => {
    let active = true;
    const controller = new AbortController();
    tickRef.current = 0;

    const fetchReadOnlySnapshot = async (nextTick: number) => {
      try {
        const res = await fetch(
          `/api/proof/snapshot?scenario=${encodeURIComponent(scenarioId)}&tick=${nextTick}`,
          {
            method: 'GET',
            headers: { Accept: 'application/json' },
            cache: 'no-store',
            signal: controller.signal,
          }
        );
        if (!res.ok) {
          throw new Error(`Bridge returned HTTP ${res.status}`);
        }
        const data = (await res.json()) as ReadOnlyProofSnapshot;
        if (active) {
          setSnapshot(data);
          setBridgeError(null);
        }
      } catch (err) {
        if (
          !active ||
          (err instanceof DOMException && err.name === 'AbortError')
        ) {
          return;
        }
        setBridgeError('Local read-only bridge unreachable, showing offline sample.');
        setSnapshot(buildReadOnlyProofSnapshot(scenarioId, nextTick));
      }
    };

    void fetchReadOnlySnapshot(0);

    if (feedPaused) {
      return () => {
        active = false;
        controller.abort();
      };
    }

    const interval = window.setInterval(() => {
      tickRef.current += 1;
      void fetchReadOnlySnapshot(tickRef.current);
    }, 2200);

    return () => {
      active = false;
      controller.abort();
      window.clearInterval(interval);
    };
  }, [scenarioId, feedPaused]);

  const plainVm = snapshot ? buildPlainEnglishViewModel(snapshot) : null;

  return (
    <div className="min-h-screen bg-[#f4f1ea] text-[#141413] flex flex-col overflow-x-hidden">
      {/* Top Navigation */}
      <header className="bg-[#faf9f5] text-[#141413] border-b border-[#ddd6cc]">
        <div className="max-w-[1360px] w-full mx-auto flex flex-col lg:flex-row lg:items-center lg:justify-between lg:h-15 lg:px-6">
          <div className="flex items-center justify-between px-4 py-3 lg:p-0 border-b border-[#e4ddd3] lg:border-b-0">
            <SceneSafeLogo variant="light" size="md" />

            <div className="flex lg:hidden items-center gap-2">
              <button
                type="button"
                data-testid="open-manual-mobile"
                onClick={() => setManualOpen(true)}
                className="px-3 py-1.5 bg-[#faf9f5] text-[#141413] border border-[#d6cfc4] rounded-[3px] text-xs font-medium cursor-pointer whitespace-nowrap"
              >
                How It Works
              </button>
              <a
                href={pdfBlobUrl || '#'}
                download="SceneSafe_User_Manual.pdf"
                data-testid="direct-download-pdf-mobile"
                onClick={(e) => {
                  if (!pdfBlobUrl) {
                    e.preventDefault();
                    triggerSceneSafeManualPdfDownload();
                  }
                }}
                className="px-3 py-1.5 bg-[#cc785c] text-[#ffffff] rounded-[3px] text-xs font-medium cursor-pointer whitespace-nowrap"
              >
                PDF
              </a>
            </div>
          </div>

          {/* Sequential Scenario Tabs */}
          <nav
            aria-label="Incident Scenarios"
            className="grid grid-cols-5 gap-1 p-2 lg:p-0 lg:flex lg:items-center lg:gap-1"
          >
            {SCENARIO_TABS.map((tab) => {
              const active = scenarioId === tab.id;
              return (
                <button
                  key={tab.id}
                  type="button"
                  data-testid={`scenario-pill-${tab.id}`}
                  aria-current={active ? 'page' : undefined}
                  onClick={() => setScenarioId(tab.id)}
                  className={`py-1.5 px-1.5 lg:px-3 text-center text-[11px] lg:text-[13px] font-medium whitespace-nowrap cursor-pointer rounded-[3px] border ${
                    active
                      ? 'bg-[#efeae0] border-[#d6cfc4] text-[#141413]'
                      : 'bg-transparent border-transparent text-[#64615b]'
                  }`}
                >
                  <span className="hidden sm:inline">{tab.desktop}</span>
                  <span className="flex flex-col items-center leading-tight sm:hidden">
                    <span className="text-[11px] font-semibold">
                      {tab.mobileNum}.
                    </span>
                    <span
                      className={`text-[9.5px] mt-0.5 ${
                        active ? 'text-[#252523]' : 'text-[#8e8b82]'
                      }`}
                    >
                      {tab.mobileShort}
                    </span>
                  </span>
                </button>
              );
            })}
          </nav>

          {/* Desktop Right Actions */}
          <div className="hidden lg:flex items-center gap-2 shrink-0">
            <button
              type="button"
              data-testid="open-manual-desktop"
              onClick={() => setManualOpen(true)}
              className="px-3 py-1.5 bg-[#faf9f5] text-[#141413] border border-[#d6cfc4] rounded-[3px] text-xs font-medium cursor-pointer whitespace-nowrap"
            >
              How It Works
            </button>
            <a
              href={pdfBlobUrl || '#'}
              download="SceneSafe_User_Manual.pdf"
              data-testid="direct-download-pdf-desktop"
              onClick={(e) => {
                if (!pdfBlobUrl) {
                  e.preventDefault();
                  triggerSceneSafeManualPdfDownload();
                }
              }}
              className="px-3.5 py-1.5 bg-[#cc785c] text-[#ffffff] rounded-[3px] text-xs font-medium cursor-pointer whitespace-nowrap"
            >
              Download PDF
            </a>
          </div>
        </div>
      </header>

      {/* Single-Line Context Bar */}
      <div className="bg-[#f3efe7] border-b border-[#ddd6cc]">
        <div className="max-w-[1360px] w-full mx-auto px-4 sm:px-6 py-2 flex flex-wrap items-center justify-between gap-2 text-xs text-[#5c5953]">
          <p className="text-[12.5px] text-[#3d3d3a]">
            Fail-safe monitor that checks AI incident fixes before anything
            changes.
          </p>

          <div className="font-mono text-[11px] text-[#64615b]" data-testid="backend-connection-label">
            {bridgeError ? (
              <span className="text-[#945806]">{bridgeError}</span>
            ) : snapshot?.bridge.dataSource === 'SCENESAFE_RO_MCP' ? (
              <span className="text-[#21693a]">
                Connected: scenesafe-ro MCP (read-only) / TrueForge holds approvals
              </span>
            ) : snapshot?.bridge.dataSource === 'SCENESAFE_SQLITE_VAULT' ? (
              <span>
                Connected: scenesafe.db Vault (read-only) / TrueForge holds approvals
              </span>
            ) : (
              <span>View-Only Companion / TrueForge holds approvals</span>
            )}
          </div>
        </div>
      </div>

      {/* Main Content */}
      <main className="flex-1 max-w-[1360px] w-full mx-auto px-3 sm:px-6 py-5 flex flex-col gap-4">
        {!snapshot || !plainVm ? (
          <ProofLoadingSkeleton />
        ) : (
          <>
            <IncidentOverviewSheet snapshot={snapshot} />

            <div className="grid grid-cols-1 lg:grid-cols-2 gap-4 items-stretch">
              <div className="min-w-0">
                <TelemetryPanel
                  scenario={snapshot.scenario}
                  graphPoints={snapshot.graphPoints}
                  vaultProof={snapshot.vaultProof}
                  shortStatusLabel={plainVm.chartShortStatus}
                />
              </div>
              <div className="min-w-0">
                <LiveTrafficWindow
                  snapshot={snapshot}
                  feedPaused={feedPaused}
                  onToggleFeedPaused={() => setFeedPaused((p) => !p)}
                />
              </div>
            </div>

            <TechnicalProofDrawer snapshot={snapshot} />
          </>
        )}
      </main>

      {/* Clean Institutional Footer with Terms of Service & Privacy Policy */}
      <footer className="bg-[#faf9f5] text-[#64615b] border-t border-[#ddd6cc]">
        <div className="max-w-[1360px] w-full mx-auto px-4 sm:px-6 py-4 flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3 text-xs">
          <div className="flex flex-wrap items-center gap-2.5">
            <SceneSafeLogo variant="light" size="sm" />
            <span className="text-[#64615b]">
              Read-only proof monitor alongside TrueForge Chat UI
            </span>
          </div>

          <nav aria-label="Footer Legal and Documentation" className="flex flex-wrap items-center gap-4 text-[12px]">
            <button
              type="button"
              data-testid="open-terms-modal"
              onClick={() => setLegalDoc('terms')}
              className="text-[#3d3d3a] underline-offset-2 hover:underline cursor-pointer"
            >
              Terms of Service
            </button>
            <button
              type="button"
              data-testid="open-privacy-modal"
              onClick={() => setLegalDoc('privacy')}
              className="text-[#3d3d3a] underline-offset-2 hover:underline cursor-pointer"
            >
              Privacy Policy
            </button>
            <button
              type="button"
              onClick={() => setManualOpen(true)}
              className="text-[#3d3d3a] underline-offset-2 hover:underline cursor-pointer"
            >
              Documentation
            </button>
          </nav>
        </div>
      </footer>

      <ManualModal
        open={manualOpen}
        pdfBlobUrl={pdfBlobUrl}
        onClose={() => setManualOpen(false)}
      />

      <LegalModal doc={legalDoc} onClose={() => setLegalDoc(null)} />
    </div>
  );
}
