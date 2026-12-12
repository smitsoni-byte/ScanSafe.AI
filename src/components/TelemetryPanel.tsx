import { useState } from 'react';
import type { GraphDataPoint } from '../lib/liveTrafficEngine';
import type { ReadOnlyProofSnapshot } from '../lib/proofBridgeService';

interface TelemetryPanelProps {
  scenario: ReadOnlyProofSnapshot['scenario'];
  graphPoints: GraphDataPoint[];
  vaultProof?: ReadOnlyProofSnapshot['vaultProof'];
  shortStatusLabel: string;
}

export function TelemetryPanel({
  scenario,
  graphPoints,
  vaultProof,
  shortStatusLabel,
}: TelemetryPanelProps) {
  const [hoveredIdx, setHoveredIdx] = useState<number | null>(null);

  const isStale = scenario.id === 'S6';
  const volumeUnit = vaultProof?.volumeUnit ?? 'req/min';
  const activeIdx =
    hoveredIdx !== null && hoveredIdx < graphPoints.length
      ? hoveredIdx
      : Math.max(0, graphPoints.length - 1);

  const activePoint = graphPoints[activeIdx] || {
    time: '08:11:00',
    rps: 0,
    error5xxPct: 0,
    attackRatePct: 0,
  };

  // Shared percentage scale for Failed Requests % and Attack Traffic %
  const peakPct = Math.max(
    10,
    ...graphPoints.map((p) => Math.max(p.error5xxPct, p.attackRatePct))
  );
  const yMaxPct = peakPct > 30 ? 75 : peakPct > 20 ? 30 : 25;
  const yMidPct = Math.round(yMaxPct / 2);

  // Separate scale for Recent Traffic Volume bars below
  const peakRps = Math.max(600, ...graphPoints.map((p) => p.rps));
  const rpsMax = peakRps > 900 ? 1200 : 900;

  const svgWidth = 560;
  const svgHeight = 148;
  const padLeft = 40;
  const padRight = 18;
  const padTop = 14;
  const padBottom = 16;
  const plotW = svgWidth - padLeft - padRight;
  const plotH = svgHeight - padTop - padBottom;

  const xForIndex = (idx: number) =>
    padLeft +
    (graphPoints.length <= 1
      ? plotW / 2
      : (idx / (graphPoints.length - 1)) * plotW);

  const yForPct = (pct: number) => {
    const clamped = Math.min(Math.max(pct, 0), yMaxPct);
    return padTop + plotH - (clamped / yMaxPct) * plotH;
  };

  const errorPoints = graphPoints.map((p, idx) => ({
    x: xForIndex(idx),
    y: yForPct(p.error5xxPct),
  }));
  const attackPoints = graphPoints.map((p, idx) => ({
    x: xForIndex(idx),
    y: yForPct(p.attackRatePct),
  }));

  const errorPolyline = errorPoints
    .map((p) => `${p.x.toFixed(1)},${p.y.toFixed(1)}`)
    .join(' ');
  const attackPolyline = attackPoints
    .map((p) => `${p.x.toFixed(1)},${p.y.toFixed(1)}`)
    .join(' ');

  const sloY = yForPct(1.0);

  return (
    <section
      aria-label="Traffic and Error Trend"
      className="bg-[#faf9f5] border border-[#ddd6cc] rounded-[4px] p-4 sm:p-5 h-full flex flex-col justify-between min-w-0"
    >
      <div>
        <div className="flex items-center justify-between gap-2 pb-3 mb-3.5 border-b border-[#e8e2d9]">
          <div className="flex items-baseline gap-2 min-w-0">
            <h2 className="text-[16px] font-semibold tracking-[-0.015em] text-[#141413] whitespace-nowrap">
              Traffic and Error Trend
            </h2>
            <span
              data-testid="telemetry-short-status"
              className="text-xs font-mono text-[#64615b] whitespace-nowrap truncate"
            >
              / {shortStatusLabel}
            </span>
          </div>

          <span className="font-mono text-[11px] text-[#64615b] whitespace-nowrap tabular-nums shrink-0">
            {hoveredIdx !== null ? 'Selected' : 'Latest'} {activePoint.time}
          </span>
        </div>

        <div className="bg-[#f7f4ee] border border-[#e4ddd3] rounded-[3px] p-3">
          {/* Legend Row (Threshold integrated cleanly here, zero floating SVG labels) */}
          <div className="flex flex-wrap items-center justify-between gap-x-3 gap-y-1 mb-2 text-[11px] text-[#3d3d3a]">
            <div className="flex flex-wrap items-center gap-x-3.5 gap-y-1">
              <span className="inline-flex items-center gap-1.5 font-medium whitespace-nowrap">
                <span className="inline-block w-2.5 h-0.5 bg-[#cc785c]" />
                Failed Requests %
                <span className="font-mono text-[#64615b] tabular-nums">
                  ({isStale ? 'N/A' : `${activePoint.error5xxPct.toFixed(1)}%`})
                </span>
              </span>
              <span className="inline-flex items-center gap-1.5 font-medium whitespace-nowrap">
                <span className="inline-block w-2.5 h-0.5 border-t-2 border-dashed border-[#2b7a6c]" />
                Attack Traffic %
                <span className="font-mono text-[#64615b] tabular-nums">
                  ({isStale ? 'N/A' : `${activePoint.attackRatePct.toFixed(1)}%`})
                </span>
              </span>
            </div>

            <span className="inline-flex items-center gap-1.5 font-mono text-[10.5px] text-[#21693a] whitespace-nowrap">
              <span className="inline-block w-2.5 border-t border-dashed border-[#21693a]" />
              1% Safe Limit
            </span>
          </div>

          <svg
            viewBox={`0 0 ${svgWidth} ${svgHeight}`}
            className="w-full h-36 sm:h-40 block"
            role="img"
            aria-label="Failed Requests and Attack Traffic Percentage Chart"
            onMouseLeave={() => setHoveredIdx(null)}
          >
            {/* Horizontal Y-Axis Gridlines */}
            {[0, yMidPct, yMaxPct].map((val) => {
              const y = yForPct(val);
              return (
                <g key={val}>
                  <line
                    x1={padLeft}
                    y1={y}
                    x2={svgWidth - padRight}
                    y2={y}
                    stroke="#e2dad0"
                    strokeWidth="1"
                  />
                  <text
                    x={padLeft - 6}
                    y={y + 3.5}
                    textAnchor="end"
                    fill="#64615b"
                    fontSize="10"
                    fontFamily="JetBrains Mono, monospace"
                  >
                    {val}%
                  </text>
                </g>
              );
            })}

            {/* 1% Safe Limit Reference Line */}
            <line
              x1={padLeft}
              y1={sloY}
              x2={svgWidth - padRight}
              y2={sloY}
              stroke="#21693a"
              strokeWidth="1"
              strokeDasharray="3 3"
              opacity="0.75"
            />

            {/* Selected Column Guide */}
            {graphPoints[activeIdx] && (
              <line
                x1={xForIndex(activeIdx)}
                y1={padTop}
                x2={xForIndex(activeIdx)}
                y2={padTop + plotH}
                stroke="#141413"
                strokeWidth="1"
                strokeDasharray="2 3"
                opacity="0.22"
              />
            )}

            {/* Attack Traffic (%) Line */}
            <polyline
              fill="none"
              stroke="#2b7a6c"
              strokeWidth="1.8"
              strokeDasharray="5 3"
              points={attackPolyline}
            />

            {/* Failed Requests (%) Line (Flat editorial stroke, no gradient fill) */}
            <polyline
              fill="none"
              stroke="#cc785c"
              strokeWidth="2.2"
              points={errorPolyline}
            />

            {/* Data Points & Hit Columns */}
            {graphPoints.map((pt, idx) => {
              const x = xForIndex(idx);
              const yErr = yForPct(pt.error5xxPct);
              const yAtk = yForPct(pt.attackRatePct);
              const isSelected = idx === activeIdx;
              const colW = plotW / Math.max(1, graphPoints.length - 1);

              return (
                <g
                  key={`${pt.time}-${idx}`}
                  className="cursor-pointer"
                  onMouseEnter={() => setHoveredIdx(idx)}
                  onClick={() => setHoveredIdx(idx)}
                >
                  <rect
                    x={x - colW / 2}
                    y={padTop}
                    width={colW}
                    height={plotH}
                    fill="transparent"
                  />
                  <circle
                    cx={x}
                    cy={yAtk}
                    r={isSelected ? '3.4' : '2.2'}
                    fill="#2b7a6c"
                    stroke="#faf9f5"
                    strokeWidth="1.2"
                  />
                  <circle
                    cx={x}
                    cy={yErr}
                    r={isSelected ? '4.2' : '3'}
                    fill="#cc785c"
                    stroke="#faf9f5"
                    strokeWidth="1.4"
                  />
                </g>
              );
            })}
          </svg>

          {/* Recent Traffic Volume Bars */}
          <div className="mt-2.5 pt-2.5 border-t border-[#e4ddd3]">
            <div className="flex items-center justify-between gap-2 text-[11px] text-[#64615b] mb-2">
              <span className="font-medium text-[#141413] whitespace-nowrap">
                Recent Traffic ({volumeUnit})
              </span>
              <span className="font-mono text-[10px] whitespace-nowrap">
                Select a time slice to inspect
              </span>
            </div>

            <div className="grid grid-cols-5 gap-1.5 sm:gap-2 font-mono tabular-nums">
              {graphPoints.map((pt, idx) => {
                const isSelected = idx === activeIdx;
                const barPct =
                  pt.rps <= 0
                    ? 0
                    : Math.min(100, Math.max(12, (pt.rps / rpsMax) * 100));

                return (
                  <button
                    key={`${pt.time}-${idx}`}
                    type="button"
                    onMouseEnter={() => setHoveredIdx(idx)}
                    onFocus={() => setHoveredIdx(idx)}
                    onClick={() => setHoveredIdx(idx)}
                    className={`rounded-[3px] px-1.5 sm:px-2 py-1.5 text-left cursor-pointer border min-w-0 ${
                      isSelected
                        ? 'bg-[#faf9f5] border-[#141413]'
                        : 'bg-[#faf9f5]/80 border-[#e4ddd3]'
                    }`}
                  >
                    <div className="flex items-end h-5 mb-1">
                      <div
                        className={`w-full rounded-[1px] ${
                          isSelected ? 'bg-[#141413]' : 'bg-[#a69f94]'
                        }`}
                        style={{ height: `${barPct}%` }}
                      />
                    </div>
                    <div className="text-[11px] font-medium text-[#141413] leading-tight whitespace-nowrap">
                      {pt.rps}
                    </div>
                    <div className="text-[9.5px] text-[#64615b] mt-0.5 whitespace-nowrap">
                      <span className="sm:hidden">{pt.time.slice(3)}</span>
                      <span className="hidden sm:inline">{pt.time}</span>
                    </div>
                  </button>
                );
              })}
            </div>
          </div>
        </div>
      </div>

      <div className="mt-3 pt-2.5 border-t border-[#e8e2d9] flex flex-wrap items-center justify-between gap-2 text-[11px] text-[#64615b]">
        <span>
          Target deployment:{' '}
          <strong className="font-mono font-medium text-[#141413]">
            {scenario.currentDeployment}
          </strong>
        </span>
        {vaultProof && (
          <span className="font-mono text-[#21693a]">
            Ed25519 vault verified ({vaultProof.checksPassed}/{vaultProof.checksTotal})
          </span>
        )}
      </div>
    </section>
  );
}
