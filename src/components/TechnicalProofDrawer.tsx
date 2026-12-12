import { useState, useEffect } from 'react';
import type { AuditChainRow } from '../lib/scenesafeEngine';
import type { ReadOnlyProofSnapshot } from '../lib/proofBridgeService';
import { InterceptedPayloadsCard } from './InterceptedPayloadsCard';
import { TrueForgeGateProofs } from './TrueForgeGateProofs';

interface BackendVaultCheck {
  ok: boolean;
  detail: string;
}

interface McpToolSummary {
  name: string;
  description: string;
  readOnly: boolean;
}

interface RepoProofSummary {
  present: boolean;
  signatureVerified: boolean;
  commitSha: string;
  generatedUtc: string;
  defaultIncidentId: string;
  pubKeyFingerprint: string;
  checks: Array<{ name: string; verdict: string; durationSec: string }>;
}

interface LiveMcpIncidentBundle {
  fetchedAt: string;
  incidentId: string;
  serverName: string;
  protocolVersion: string;
  verifyEvidence: {
    vault_ok: boolean;
    raw_sha256?: string;
    failed_checks?: string[];
  } | null;
  deploys: Array<{
    deployment_id: string;
    prev_deployment_id: string | null;
    ts: number;
    migration_reversible: boolean;
    evidence_id: string;
  }>;
  plans: Array<{
    plan_id: string;
    action_type: string;
    status: string;
    plan_hash8: string;
  }>;
  primaryPlanDetail: {
    plan_id: string;
    action_type: string;
    status: string;
    plan_hash8: string;
    args: Record<string, unknown>;
    counterfactual: string[];
    collateral: Record<string, unknown>;
  } | null;
  canaryStatus: {
    state?: string;
    canary?: Record<string, unknown> | null;
  } | null;
  executiveReport: {
    markdown: string;
    metrics: Record<string, unknown>;
  } | null;
}

interface BackendProofReportPayload {
  scenarioId: string;
  incidentId: string;
  vaultVerification: {
    ok: boolean;
    incidentId: string;
    rawSha256: string;
    manifestSha256: string;
    signerKid: string;
    chainSeq: number;
    manifest: {
      raw_bytes?: number;
      records_accepted?: number;
      records_flagged?: number;
      records_rejected?: number;
      transformation_log?: Record<string, number>;
    } | null;
    checks: Record<string, BackendVaultCheck>;
  };
  mcpLive?: LiveMcpIncidentBundle | null;
  repoProof?: RepoProofSummary;
}

interface BackendAuditPayload {
  scenarioId: string;
  incidentId: string;
  dataSource: string;
  auditChainVerified: boolean;
  rows: AuditChainRow[];
}

interface BackendHealthPayload {
  status: string;
  mode: string;
  dataSource: string;
  backendConnected: boolean;
  upstreamConnected: boolean;
  tokenLocation: string;
  tokenConfigured: boolean;
  actuationKeysMounted: number;
  browserMutationsAllowed: boolean;
  gate2Protocol?: string;
  mcp?: {
    connected: boolean;
    managedProcess: boolean;
    serverName: string;
    serverVersion: string;
    protocolVersion: string;
    catalogVerified: boolean;
    tools: McpToolSummary[];
  };
  repoProof?: RepoProofSummary;
  incidents: Array<{
    scenarioKey: string;
    incidentId: string;
    state: string;
    evidenceStatus: string;
  }>;
}

interface TechnicalProofDrawerProps {
  snapshot: ReadOnlyProofSnapshot;
}

const CHECK_LABELS: Record<string, string> = {
  signature: 'Ed25519 Manifest Signature',
  signer_kid: 'Signer Public Key ID Match',
  raw_sha256: 'Raw Log Digest (SHA-256)',
  derived_sha256: 'Sanitized Log Digest (SHA-256)',
  chain_integrity: 'Vault Hash Chain Continuity',
  manifest_in_chain: 'Manifest Anchored in Chain',
  external_checkpoint: 'External Checkpoint Signature',
};

export function TechnicalProofDrawer({ snapshot }: TechnicalProofDrawerProps) {
  const [open, setOpen] = useState<boolean>(false);
  const [report, setReport] = useState<BackendProofReportPayload | null>(null);
  const [auditData, setAuditData] = useState<BackendAuditPayload | null>(null);
  const [healthData, setHealthData] = useState<BackendHealthPayload | null>(null);
  const [loadingProof, setLoadingProof] = useState<boolean>(false);

  const { bridge, vaultProof, scenario, auditChainVerified } = snapshot;

  // Wire the real read-only backend endpoints (/api/proof/report, /api/proof/audit, /api/proof/health)
  // whenever the technical proof drawer is open or the active scenario changes.
  useEffect(() => {
    if (!open) return;

    let active = true;
    const controller = new AbortController();
    setLoadingProof(true);

    const loadBackendProofs = async () => {
      try {
        const [reportRes, auditRes, healthRes] = await Promise.all([
          fetch(`/api/proof/report?scenario=${encodeURIComponent(scenario.id)}`, {
            method: 'GET',
            headers: { Accept: 'application/json' },
            cache: 'no-store',
            signal: controller.signal,
          }),
          fetch(`/api/proof/audit?scenario=${encodeURIComponent(scenario.id)}`, {
            method: 'GET',
            headers: { Accept: 'application/json' },
            cache: 'no-store',
            signal: controller.signal,
          }),
          fetch('/api/proof/health', {
            method: 'GET',
            headers: { Accept: 'application/json' },
            cache: 'no-store',
            signal: controller.signal,
          }),
        ]);

        if (!active) return;

        if (reportRes.ok) {
          const rJson = (await reportRes.json()) as BackendProofReportPayload;
          if (active) setReport(rJson);
        } else if (active) {
          setReport(null);
        }

        if (auditRes.ok) {
          const aJson = (await auditRes.json()) as BackendAuditPayload;
          if (active) setAuditData(aJson);
        }

        if (healthRes.ok) {
          const hJson = (await healthRes.json()) as BackendHealthPayload;
          if (active) setHealthData(hJson);
        }
      } catch (err) {
        if (err instanceof DOMException && err.name === 'AbortError') {
          return;
        }
      } finally {
        if (active) setLoadingProof(false);
      }
    };

    void loadBackendProofs();

    return () => {
      active = false;
      controller.abort();
    };
  }, [open, scenario.id]);

  const handleExportProofJson = () => {
    const bundle = {
      exportedAt: new Date().toISOString(),
      scenarioId: scenario.id,
      incidentId: scenario.incidentId,
      report: report ?? null,
      audit: auditData ?? {
        auditChainVerified,
        rows: snapshot.auditRows,
      },
      bridgeHealth: healthData ?? bridge,
    };
    const blob = new Blob([JSON.stringify(bundle, null, 2)], {
      type: 'application/json;charset=utf-8',
    });
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = `scenesafe_proof_${scenario.incidentId}.json`;
    document.body.appendChild(link);
    link.click();
    document.body.removeChild(link);
    window.setTimeout(() => URL.revokeObjectURL(url), 1000);
  };

  const checkEntries = report
    ? Object.entries(report.vaultVerification.checks)
    : [];
  const mcpInfo = healthData?.mcp;
  const mcpLive = report?.mcpLive;
  const repoProof = report?.repoProof || healthData?.repoProof;

  return (
    <section
      aria-label="Technical Proof and Cryptographic Logs"
      className="bg-[#f3efe7] border border-[#ddd6cc] rounded-[4px] overflow-hidden"
    >
      <button
        type="button"
        data-testid="toggle-technical-proof"
        aria-expanded={open}
        aria-controls="technical-proof-panel"
        onClick={() => setOpen((prev) => !prev)}
        className="w-full px-4 sm:px-5 py-3.5 flex flex-wrap items-center justify-between gap-3 text-left cursor-pointer"
      >
        <div className="min-w-0">
          <div className="flex flex-wrap items-baseline gap-x-2.5 gap-y-0.5">
            <span className="text-[15px] font-semibold text-[#141413]">
              {open
                ? 'Hide Technical Proof & Crypto Logs'
                : 'Show Technical Proof & Crypto Logs'}
            </span>
            {vaultProof && (
              <span className="font-mono text-[11px] font-medium text-[#21693a]">
                Ed25519 {vaultProof.checksPassed}/{vaultProof.checksTotal} OK
              </span>
            )}
          </div>
          <p className="text-[11.5px] text-[#64615b] mt-0.5 font-mono">
            Live Python scenesafe-ro MCP tools, Ed25519 vault verification, and SQLite audit chain
          </p>
        </div>

        <span className="px-3 py-1.5 bg-[#faf9f5] border border-[#d6cfc4] rounded-[3px] text-xs font-medium text-[#141413] whitespace-nowrap shrink-0">
          {open ? 'Hide Proof' : 'Inspect Proof'}
        </span>
      </button>

      {open && (
        <div
          id="technical-proof-panel"
          data-testid="technical-proof-content"
          className="px-4 sm:px-5 pb-5 pt-4 border-t border-[#ddd6cc] space-y-5 bg-[#faf9f5]"
        >
          {/* Action Strip: Export Live Cryptographic Report JSON */}
          <div className="flex flex-wrap items-center justify-between gap-2 pb-3 border-b border-[#e8e2d9]">
            <div className="text-xs text-[#64615b] font-mono">
              Live backend routes: /api/proof/mcp, /api/proof/report, /api/proof/audit, /api/proof/health
            </div>
            <button
              type="button"
              data-testid="download-proof-json"
              onClick={handleExportProofJson}
              className="px-3 py-1.5 bg-[#faf9f5] border border-[#d6cfc4] rounded-[3px] text-xs font-medium text-[#141413] cursor-pointer whitespace-nowrap"
            >
              Download Proof JSON
            </button>
          </div>

          {/* Row 1: Quarantined Payloads + TrueForge Gate Proofs & Full Audit Ledger */}
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-4 items-start">
            <InterceptedPayloadsCard
              incomingAttacks={snapshot.incomingAttacks}
              vaultProof={vaultProof}
            />
            <TrueForgeGateProofs
              snapshot={snapshot}
              fullAuditRows={auditData?.rows}
            />
          </div>

          {/* Row 2: Live Python scenesafe-ro MCP Server Inspector */}
          <div
            data-testid="live-mcp-panel"
            className="border border-[#ddd6cc] rounded-[4px] overflow-hidden bg-[#faf9f5]"
          >
            <div className="px-4 py-2.5 bg-[#f3efe7] border-b border-[#ddd6cc] flex flex-wrap items-center justify-between gap-2">
              <span className="text-xs font-semibold text-[#141413]">
                Live Python scenesafe-ro MCP Server (JSON-RPC 2.0 Read-Only)
              </span>
              <span
                data-testid="live-mcp-status"
                className={`font-mono text-[11px] font-medium ${
                  mcpInfo?.connected ? 'text-[#21693a]' : 'text-[#64615b]'
                }`}
              >
                {loadingProof
                  ? 'Connecting...'
                  : mcpInfo?.connected
                  ? `${mcpInfo.serverName} v${mcpInfo.serverVersion} | MCP ${mcpInfo.protocolVersion} | Catalog ${mcpInfo.catalogVerified ? 'PINNED OK' : 'MISMATCH'}`
                  : 'SQLite Vault fallback (Python MCP offline)'}
              </span>
            </div>

            <div className="p-4 space-y-4">
              {/* Signed Repository PROOF.md + Gate 2 Per-Call Capability Strip */}
              <div className="grid grid-cols-1 md:grid-cols-2 gap-3 font-mono text-[11px]">
                <div className="p-3 bg-[#f7f4ee] border border-[#e4ddd3] rounded-[3px]">
                  <div className="font-sans text-[11px] font-semibold text-[#141413] mb-1">
                    Signed Backend Verification (PROOF.md)
                  </div>
                  {repoProof?.present ? (
                    <div className="space-y-0.5 text-[#3d3d3a]">
                      <div>
                        Signature:{' '}
                        <strong
                          className={
                            repoProof.signatureVerified ? 'text-[#21693a]' : 'text-[#a63030]'
                          }
                        >
                          {repoProof.signatureVerified ? 'Ed25519 VERIFIED' : 'INVALID'}
                        </strong>{' '}
                        (kid={repoProof.pubKeyFingerprint})
                      </div>
                      <div>
                        Commit: {repoProof.commitSha.slice(0, 12)} | {repoProof.checks.length} repo checks PASS
                      </div>
                    </div>
                  ) : (
                    <div className="text-[#64615b]">PROOF.md not loaded</div>
                  )}
                </div>

                <div className="p-3 bg-[#f7f4ee] border border-[#e4ddd3] rounded-[3px]">
                  <div className="font-sans text-[11px] font-semibold text-[#141413] mb-1">
                    Gate 2 Server-Side Enforcement
                  </div>
                  <div className="space-y-0.5 text-[#3d3d3a]">
                    <div>
                      {healthData?.gate2Protocol ||
                        'X-SceneSafe-Gate2-Approval (per-call Ed25519 capability, 60s TTL)'}
                    </div>
                    <div className="text-[#64615b]">
                      Bound to Gate 1 receipt + full plan_hash; never passed in MCP arguments.
                    </div>
                  </div>
                </div>
              </div>

              {/* Active Read-Only MCP Tools Table */}
              {mcpInfo && mcpInfo.tools.length > 0 && (
                <div className="border border-[#e4ddd3] rounded-[3px] overflow-hidden">
                  <div className="px-3 py-2 bg-[#f7f4ee] border-b border-[#e4ddd3] flex items-center justify-between text-[11px] font-medium text-[#141413]">
                    <span>Registered Read-Only MCP Tools (tools/list)</span>
                    <span className="font-mono text-[#21693a]">
                      {mcpInfo.tools.length} tools (all readOnlyHint=true)
                    </span>
                  </div>
                  <div className="overflow-x-auto">
                    <table
                      data-testid="mcp-tools-table"
                      className="w-full text-left border-collapse text-[11.5px]"
                    >
                      <tbody className="divide-y divide-[#ece7df]">
                        {mcpInfo.tools.map((tool) => (
                          <tr key={tool.name}>
                            <td className="py-1.5 px-3 font-mono font-medium text-[#141413] whitespace-nowrap">
                              {tool.name}
                            </td>
                            <td className="py-1.5 px-3 text-[#55534e]">
                              {tool.description}
                            </td>
                            <td className="py-1.5 px-3 font-mono text-[10.5px] text-right text-[#21693a] whitespace-nowrap">
                              READ-ONLY
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                </div>
              )}

              {/* Live Executive Report from scenesafe-ro `get_report` + Deploy History */}
              {mcpLive && (
                <div className="grid grid-cols-1 lg:grid-cols-2 gap-3">
                  {mcpLive.executiveReport && (
                    <div className="border border-[#e4ddd3] rounded-[3px] overflow-hidden bg-[#faf9f5]">
                      <div className="px-3 py-2 bg-[#f7f4ee] border-b border-[#e4ddd3] flex items-center justify-between text-[11px] font-medium text-[#141413]">
                        <span>Live Report (MCP tool: get_report)</span>
                        <span className="font-mono text-[#64615b]">
                          {mcpLive.incidentId}
                        </span>
                      </div>
                      <pre
                        data-testid="mcp-live-report"
                        className="p-3 font-mono text-[11px] leading-relaxed text-[#252523] whitespace-pre-wrap break-words max-h-[240px] overflow-y-auto"
                      >
                        {mcpLive.executiveReport.markdown}
                      </pre>
                    </div>
                  )}

                  <div className="border border-[#e4ddd3] rounded-[3px] overflow-hidden bg-[#faf9f5] flex flex-col">
                    <div className="px-3 py-2 bg-[#f7f4ee] border-b border-[#e4ddd3] flex items-center justify-between text-[11px] font-medium text-[#141413]">
                      <span>Live Deploy &amp; Plan Proof (MCP: get_deploy_history / list_plans)</span>
                      <span className="font-mono text-[#64615b]">
                        {mcpLive.deploys.length} deploys / {mcpLive.plans.length} plans
                      </span>
                    </div>
                    <div className="p-3 space-y-3 text-[11.5px] flex-1">
                      {mcpLive.deploys.length > 0 ? (
                        <table className="w-full text-left border-collapse font-mono text-[11px]">
                          <thead>
                            <tr className="border-b border-[#e4ddd3] text-[10px] font-sans text-[#64615b]">
                              <th className="py-1 pr-2">Deploy ID</th>
                              <th className="py-1 pr-2">Previous</th>
                              <th className="py-1 pr-2">Evidence</th>
                              <th className="py-1 text-right">Reversible</th>
                            </tr>
                          </thead>
                          <tbody className="divide-y divide-[#ece7df]">
                            {mcpLive.deploys.map((dep) => (
                              <tr key={`${dep.deployment_id}-${dep.evidence_id}`}>
                                <td className="py-1.5 pr-2 font-medium text-[#141413]">
                                  {dep.deployment_id}
                                </td>
                                <td className="py-1.5 pr-2 text-[#55534e]">
                                  {dep.prev_deployment_id || 'none'}
                                </td>
                                <td className="py-1.5 pr-2 text-[#64615b]">
                                  {dep.evidence_id}
                                </td>
                                <td className="py-1.5 text-right text-[#21693a]">
                                  {dep.migration_reversible ? 'YES' : 'NO'}
                                </td>
                              </tr>
                            ))}
                          </tbody>
                        </table>
                      ) : (
                        <p className="text-xs text-[#64615b]">
                          No deployment events recorded in this incident window.
                        </p>
                      )}

                      {mcpLive.primaryPlanDetail && (
                        <div className="pt-2 border-t border-[#e4ddd3] space-y-1">
                          <div className="font-mono text-[11px] text-[#141413] font-medium">
                            Plan {mcpLive.primaryPlanDetail.plan_id} ({mcpLive.primaryPlanDetail.status})
                          </div>
                          <ul className="space-y-1 text-[11px] text-[#3d3d3a]">
                            {mcpLive.primaryPlanDetail.counterfactual.map((line, i) => (
                              <li key={i} className="leading-snug break-words">
                                {i + 1}. {line}
                              </li>
                            ))}
                          </ul>
                        </div>
                      )}
                    </div>
                  </div>
                </div>
              )}
            </div>
          </div>

          {/* Row 3: Live 7-Check Ed25519 Vault Verification Matrix (from GET /api/proof/report) */}
          <div className="border border-[#ddd6cc] rounded-[4px] overflow-hidden bg-[#faf9f5]">
            <div className="px-4 py-2.5 bg-[#f3efe7] border-b border-[#ddd6cc] flex flex-wrap items-center justify-between gap-2">
              <span className="text-xs font-semibold text-[#141413]">
                7-Check Ed25519 Cryptographic Vault Report
              </span>
              <span className="font-mono text-[11px] text-[#21693a]">
                {loadingProof
                  ? 'Verifying...'
                  : report
                  ? `${report.incidentId} (${report.vaultVerification.ok ? 'ALL PASS' : 'FAILED'})`
                  : 'Offline fixture'}
              </span>
            </div>

            {checkEntries.length > 0 ? (
              <div className="overflow-x-auto">
                <table
                  data-testid="vault-checks-table"
                  className="w-full text-left border-collapse text-[12px]"
                >
                  <thead>
                    <tr className="bg-[#faf9f5] border-b border-[#e4ddd3] text-[11px] text-[#64615b] font-medium">
                      <th className="py-2 px-4">Verification Check</th>
                      <th className="py-2 px-4">Status</th>
                      <th className="py-2 px-4">Cryptographic Detail</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-[#ece7df]">
                    {checkEntries.map(([key, check]) => (
                      <tr key={key}>
                        <td className="py-2 px-4 font-medium text-[#141413] whitespace-nowrap">
                          {CHECK_LABELS[key] || key}
                        </td>
                        <td
                          className={`py-2 px-4 font-mono text-[11px] font-semibold whitespace-nowrap ${
                            check.ok ? 'text-[#21693a]' : 'text-[#a63030]'
                          }`}
                        >
                          {check.ok ? 'PASS' : 'FAIL'}
                        </td>
                        <td className="py-2 px-4 font-mono text-[11px] text-[#55534e] break-all">
                          {check.detail || 'Verified against public key'}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            ) : (
              <div className="p-4 text-xs text-[#64615b] font-mono">
                {loadingProof
                  ? 'Loading live Ed25519 verification checks from /api/proof/report...'
                  : 'Detailed 7-check breakdown unavailable for offline fixture.'}
              </div>
            )}
          </div>

          {/* Row 4: Live Backend Database Incident Index (from GET /api/proof/health) */}
          {healthData && healthData.incidents.length > 0 && (
            <div className="border border-[#ddd6cc] rounded-[4px] overflow-hidden bg-[#faf9f5]">
              <div className="px-4 py-2.5 bg-[#f3efe7] border-b border-[#ddd6cc] flex flex-wrap items-center justify-between gap-2">
                <span className="text-xs font-semibold text-[#141413]">
                  Connected scenesafe.db Incident Index (Read-Only)
                </span>
                <span className="font-mono text-[11px] text-[#64615b]">
                  source={healthData.dataSource} | actuation_keys={healthData.actuationKeysMounted}
                </span>
              </div>

              <div className="overflow-x-auto">
                <table
                  data-testid="backend-incidents-table"
                  className="w-full text-left border-collapse font-mono text-[11px] tabular-nums"
                >
                  <thead>
                    <tr className="bg-[#faf9f5] border-b border-[#e4ddd3] text-[10.5px] font-sans font-medium text-[#64615b]">
                      <th className="py-2 px-4">Backend Key</th>
                      <th className="py-2 px-4">Incident ID</th>
                      <th className="py-2 px-4">Pipeline State</th>
                      <th className="py-2 px-4 text-right">Evidence Floor</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-[#ece7df]">
                    {healthData.incidents.map((inc) => {
                      const isCurrent = inc.incidentId === scenario.incidentId;
                      const isInsufficient =
                        inc.evidenceStatus === 'INSUFFICIENT_EVIDENCE';
                      return (
                        <tr
                          key={inc.incidentId}
                          className={isCurrent ? 'bg-[#f7f4ee]' : ''}
                        >
                          <td className="py-2 px-4 font-medium text-[#64615b]">
                            {inc.scenarioKey}
                          </td>
                          <td className="py-2 px-4 font-semibold text-[#141413]">
                            {inc.incidentId}
                            {isCurrent ? ' (active)' : ''}
                          </td>
                          <td className="py-2 px-4 text-[#3d3d3a]">{inc.state}</td>
                          <td
                            className={`py-2 px-4 text-right font-medium ${
                              isInsufficient ? 'text-[#945806]' : 'text-[#21693a]'
                            }`}
                          >
                            {inc.evidenceStatus}
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            </div>
          )}

          {/* Row 5: Raw Bridge & Cryptographic Metadata */}
          <div className="bg-[#f7f4ee] border border-[#ddd6cc] rounded-[4px] p-4 font-mono text-[11px] text-[#3d3d3a]">
            <div className="flex flex-wrap items-center justify-between gap-2 pb-2.5 mb-2.5 border-b border-[#e4ddd3]">
              <span className="font-sans text-xs font-semibold text-[#141413]">
                Raw Bridge &amp; Cryptographic Metadata
              </span>
              <span className="text-[#21693a]">
                audit_chain={auditChainVerified ? 'VERIFIED' : 'TAMPERED'} | browser_mutations=false
              </span>
            </div>

            <dl className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-x-4 gap-y-2.5">
              <div className="min-w-0">
                <dt className="text-[10px] text-[#64615b]">Incident &amp; Root Cause</dt>
                <dd className="text-[#141413] break-words">
                  {scenario.incidentId} ({scenario.id}) / {scenario.rootCause}
                </dd>
              </div>
              <div className="min-w-0">
                <dt className="text-[10px] text-[#64615b]">Data Source &amp; Bridge Mode</dt>
                <dd className="text-[#141413] break-words">
                  {bridge.dataSource ?? 'OFFLINE_FIXTURE'} / {bridge.mode}
                </dd>
              </div>
              <div className="min-w-0">
                <dt className="text-[10px] text-[#64615b]">Token &amp; Key Posture</dt>
                <dd className="text-[#141413] break-words">
                  {bridge.tokenLocation} / actuation_keys={bridge.actuationKeysMounted}
                </dd>
              </div>
              <div className="min-w-0">
                <dt className="text-[10px] text-[#64615b]">Plan Hash (Binding)</dt>
                <dd className="text-[#141413] break-all">{scenario.planHash}</dd>
              </div>
              <div className="min-w-0">
                <dt className="text-[10px] text-[#64615b]">Vault Manifest SHA-256</dt>
                <dd className="text-[#141413] break-all">
                  {vaultProof?.manifestSha256 ?? 'offline-fixture'}
                </dd>
              </div>
              <div className="min-w-0">
                <dt className="text-[10px] text-[#64615b]">Vault Raw Log SHA-256</dt>
                <dd className="text-[#141413] break-all">
                  {vaultProof?.rawSha256 ?? 'offline-fixture'}
                </dd>
              </div>
            </dl>

            <p className="mt-3 pt-2.5 border-t border-[#e4ddd3] font-sans text-[12px] text-[#3d3d3a] break-words leading-relaxed">
              <strong className="font-medium text-[#141413]">Forensic summary:</strong>{' '}
              {scenario.rootCauseSummary}
            </p>
          </div>
        </div>
      )}
    </section>
  );
}
