/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 *
 * Pure TypeScript PDF 1.4 binary generator for the SceneSafe Read-Only Proof Cockpit Manual.
 * Styled with Claude's warm cream (#faf9f5), warm card (#efe9de), dark espresso (#181715),
 * and coral (#cc785c) design tokens from DESIGN.md.
 */

function escapePdfText(input: string): string {
  return input
    .replace(/\\/g, '\\\\')
    .replace(/\(/g, '\\(')
    .replace(/\)/g, '\\)');
}

function rgbFill(r: number, g: number, b: number): string {
  return `${(r / 255).toFixed(3)} ${(g / 255).toFixed(3)} ${(b / 255).toFixed(3)} rg`;
}

function rgbStroke(r: number, g: number, b: number): string {
  return `${(r / 255).toFixed(3)} ${(g / 255).toFixed(3)} ${(b / 255).toFixed(3)} RG`;
}

function createPageBuilder() {
  const ops: string[] = [];

  const rectFill = (
    x: number,
    yTop: number,
    w: number,
    h: number,
    rgb: [number, number, number]
  ) => {
    const yPdf = 841.89 - yTop - h;
    ops.push(rgbFill(rgb[0], rgb[1], rgb[2]));
    ops.push(`${x.toFixed(2)} ${yPdf.toFixed(2)} ${w.toFixed(2)} ${h.toFixed(2)} re f`);
  };

  const rectStroke = (
    x: number,
    yTop: number,
    w: number,
    h: number,
    rgb: [number, number, number],
    lineWidth = 1
  ) => {
    const yPdf = 841.89 - yTop - h;
    ops.push(`${lineWidth.toFixed(2)} w`);
    ops.push(rgbStroke(rgb[0], rgb[1], rgb[2]));
    ops.push(`${x.toFixed(2)} ${yPdf.toFixed(2)} ${w.toFixed(2)} ${h.toFixed(2)} re S`);
  };

  const text = (
    str: string,
    x: number,
    yTop: number,
    font: 'F1' | 'F2' | 'F3' | 'F4',
    size: number,
    rgb: [number, number, number] = [20, 20, 19]
  ) => {
    const yPdf = 841.89 - yTop;
    ops.push('BT');
    ops.push(`/${font} ${size.toFixed(1)} Tf`);
    ops.push(rgbFill(rgb[0], rgb[1], rgb[2]));
    ops.push(`${x.toFixed(2)} ${yPdf.toFixed(2)} Td`);
    ops.push(`(${escapePdfText(str)}) Tj`);
    ops.push('ET');
  };

  const badge = (
    label: string,
    x: number,
    yTop: number,
    bg: [number, number, number],
    fg: [number, number, number],
    width?: number
  ) => {
    const w = width ?? label.length * 5.2 + 10;
    rectFill(x, yTop - 9, w, 12, bg);
    text(label, x + 5, yTop, 'F3', 7.5, fg);
    return w;
  };

  const sectionHeader = (title: string, yTop: number) => {
    rectFill(36, yTop, 523, 20, [239, 233, 222]);
    rectStroke(36, yTop, 523, 20, [230, 223, 216], 0.8);
    text(title, 46, yTop + 14, 'F1', 10.2, [20, 20, 19]);
  };

  return {
    ops,
    rectFill,
    rectStroke,
    text,
    badge,
    sectionHeader,
  };
}

function buildPage1Stream(): string {
  const p = createPageBuilder();

  // Warm cream page canvas (#faf9f5)
  p.rectFill(0, 0, 595.28, 841.89, [250, 249, 245]);

  // Claude Dark Espresso Header (#181715) with subtle Coral Accent Rule (#cc785c)
  p.rectFill(36, 30, 523, 66, [24, 23, 21]);
  p.rectFill(36, 94, 523, 2, [204, 120, 92]);
  p.text('SceneSafe  —  Read-Only Proof Cockpit Manual', 50, 58, 'F1', 15, [250, 249, 245]);

  p.rectFill(386, 44, 160, 18, [37, 35, 32]);
  p.rectStroke(386, 44, 160, 18, [204, 120, 92], 0.8);
  p.text('TRUEFORGE 0.187.0 / READ-ONLY', 393, 56, 'F3', 7.4, [250, 249, 245]);

  p.text(
    'Companion Proof Architecture Next to TrueForge Chat UI (Local RO Bridge · Zero Browser Tokens · Zero Signing Keys)',
    50,
    80,
    'F2',
    8.3,
    [160, 157, 150]
  );

  // SECTION 01
  p.sectionHeader('01. COMPANION ARCHITECTURE & STRICT SECURITY BOUNDARY', 112);
  p.text(
    'Per project rules, the AI incident-response agent and all Gate 1 / Gate 2 human approvals remain exclusively inside',
    36,
    146,
    'F2',
    9.1,
    [61, 61, 58]
  );
  p.text(
    'TrueForge Chat UI. SceneSafe runs beside TrueForge as a strictly read-only Proof Cockpit with zero mutating UI buttons.',
    36,
    159,
    'F2',
    9.1,
    [61, 61, 58]
  );

  // Two Architecture Cards
  p.rectFill(36, 170, 256, 70, [239, 233, 222]);
  p.rectStroke(36, 170, 256, 70, [230, 223, 216], 0.8);
  p.text('LOCAL READ-ONLY BRIDGE (server.ts)', 44, 184, 'F1', 8.8, [20, 20, 19]);
  p.text('Holds SCENESAFE_RO_TOKEN strictly in server-side', 44, 198, 'F2', 8.3, [61, 61, 58]);
  p.text('process.env. Exposes GET-only /api/proof/* routes', 44, 210, 'F2', 8.3, [61, 61, 58]);
  p.text('and rejects any non-GET verb with HTTP 405.', 44, 222, 'F2', 8.3, [61, 61, 58]);

  p.rectFill(303, 170, 256, 70, [24, 23, 21]);
  p.text('TRUEFORGE CHAT UI & OOB SIGNER', 311, 184, 'F1', 8.8, [250, 249, 245]);
  p.text('Owns agent turns, Gate 1 Ed25519 receipt signing,', 311, 198, 'F2', 8.3, [160, 157, 150]);
  p.text('and Gate 2 Allow/Deny actuation approvals.', 311, 210, 'F2', 8.3, [160, 157, 150]);
  p.text('Actuation keys never enter this cockpit (keys=0).', 311, 222, 'F2', 8.3, [204, 120, 92]);

  // SECTION 02
  p.sectionHeader('02. FOUR READ-ONLY PROOF SURFACES', 254);

  p.rectFill(36, 282, 256, 66, [245, 240, 232]);
  p.rectStroke(36, 282, 256, 66, [230, 223, 216], 0.8);
  p.text('01. Telemetry Proof Curve', 44, 296, 'F1', 8.8, [20, 20, 19]);
  p.text('Plots observed RPS, 5xx Error %, and Attack Rate %', 44, 310, 'F2', 8.3, [61, 61, 58]);
  p.text('alongside deterministic root-cause classification', 44, 322, 'F2', 8.3, [61, 61, 58]);
  p.text('(BUG, ATTACK, RETRY_STORM, INSUFFICIENT_EVIDENCE).', 44, 334, 'F2', 8.3, [61, 61, 58]);

  p.rectFill(303, 282, 256, 66, [245, 240, 232]);
  p.rectStroke(303, 282, 256, 66, [230, 223, 216], 0.8);
  p.text('02. Live Bridge Feed (Dark Chrome)', 311, 296, 'F1', 8.8, [20, 20, 19]);
  p.text('Polls GET /api/proof/snapshot for live :8101 HTTP', 311, 310, 'F2', 8.3, [61, 61, 58]);
  p.text('packets and 4 KPI metrics. Includes only a local', 311, 322, 'F2', 8.3, [61, 61, 58]);
  p.text('Pause/Resume poll toggle — zero server writes.', 311, 334, 'F2', 8.3, [61, 61, 58]);

  p.rectFill(36, 356, 256, 66, [245, 240, 232]);
  p.rectStroke(36, 356, 256, 66, [230, 223, 216], 0.8);
  p.text('03. Quarantined Payloads', 44, 370, 'F1', 8.8, [20, 20, 19]);
  p.text('Displays hostile prompt-injection lines (Bidi', 44, 384, 'F2', 8.3, [61, 61, 58]);
  p.text('U+202E, SQLi overrides, replay probes) stripped', 44, 396, 'F2', 8.3, [61, 61, 58]);
  p.text('by scenesafe-ro :8201 prior to LLM ingestion.', 44, 408, 'F2', 8.3, [61, 61, 58]);

  p.rectFill(303, 356, 256, 66, [245, 240, 232]);
  p.rectStroke(303, 356, 256, 66, [230, 223, 216], 0.8);
  p.text('04. TrueForge Gate Proofs & Hash Chain', 311, 370, 'F1', 8.8, [20, 20, 19]);
  p.text('Observes Counterfactual Wilson 95% UB (Opt A vs B),', 311, 384, 'F2', 8.3, [61, 61, 58]);
  p.text('Gate 1 & Gate 2 verification states, and continuous', 311, 396, 'F2', 8.3, [61, 61, 58]);
  p.text('prev_hash -> row_hash audit chain verification.', 311, 408, 'F2', 8.3, [61, 61, 58]);

  // SECTION 03
  p.sectionHeader('03. DUAL-SURFACE OPERATOR WORKFLOW (COCKPIT + TRUEFORGE)', 436);

  p.rectFill(36, 464, 523, 84, [245, 240, 232]);
  p.rectStroke(36, 464, 523, 84, [230, 223, 216], 0.8);
  p.text('STEP 1: Inspect Evidence in the Read-Only Proof Cockpit', 48, 480, 'F1', 9.2, [20, 20, 19]);
  p.badge('OBSERVE ONLY', 360, 480, [204, 120, 92], [255, 255, 255], 76);
  p.text('Select the active incident stream (S1, S2, S3, D3, or S6) to review live telemetry, verify that hostile', 48, 496, 'F2', 8.5, [61, 61, 58]);
  p.text('log lines were quarantined, and confirm Option A passes the Wilson 95% upper bound <= 5.0% safety gate.', 48, 509, 'F2', 8.5, [61, 61, 58]);
  p.text('Verify audit_chain=OK and confirm mutations=0 before authorizing any change.', 48, 522, 'F2', 8.5, [61, 61, 58]);

  p.rectFill(36, 556, 523, 72, [245, 240, 232]);
  p.rectStroke(36, 556, 523, 72, [230, 223, 216], 0.8);
  p.text('STEP 2: Sign Gate 1 Out-of-Band & Approve in TrueForge Chat UI', 48, 572, 'F1', 9.2, [20, 20, 19]);
  p.badge('TRUEFORGE UI', 360, 572, [24, 23, 21], [250, 249, 245], 76);
  p.text('Issue the Ed25519 receipt via the hardware/CLI out-of-band signer bound to the exact plan_hash.', 48, 588, 'F2', 8.5, [61, 61, 58]);
  p.text('Then execute Allow or Deny directly inside TrueForge Chat UI. No button in this cockpit can mutate state.', 48, 601, 'F2', 8.5, [61, 61, 58]);
  p.text('If telemetry probes fall below quorum (S6: 12/100), TrueForge enforces ABSTAIN_LOCKED (0/0 mutations).', 48, 614, 'F2', 8.5, [61, 61, 58]);

  p.rectFill(36, 636, 523, 66, [245, 240, 232]);
  p.rectStroke(36, 636, 523, 66, [230, 223, 216], 0.8);
  p.text('STEP 3: Verify Post-Actuation Canary & Audit Chain', 48, 652, 'F1', 9.2, [20, 20, 19]);
  p.badge('AUDIT_CHAIN=OK', 360, 652, [45, 122, 71], [255, 255, 255], 84);
  p.text('The local bridge polls scenesafe-ro (:8201) using its server-side token and streams read-only proof updates', 48, 668, 'F2', 8.5, [61, 61, 58]);
  p.text('back to this cockpit so you can independently verify canary recovery and unbroken hash-chain integrity.', 48, 681, 'F2', 8.5, [61, 61, 58]);

  // Page 1 Footer
  p.rectFill(36, 790, 523, 1.2, [204, 120, 92]);
  p.text('SCENESAFE PROOF COCKPIT  ·  READ-ONLY COMPANION MANUAL', 36, 804, 'F4', 7.5, [108, 106, 100]);
  p.text('PAGE 1 OF 2', 502, 804, 'F3', 7.5, [20, 20, 19]);

  return p.ops.join('\n');
}

function buildPage2Stream(): string {
  const p = createPageBuilder();

  // Warm cream page canvas (#faf9f5)
  p.rectFill(0, 0, 595.28, 841.89, [250, 249, 245]);

  p.rectFill(36, 30, 523, 2, [204, 120, 92]);
  p.sectionHeader('04. OBSERVED INCIDENT SCENARIO MATRIX (S1 - S6)', 42);

  // Table Header (#181715)
  p.rectFill(36, 70, 523, 22, [24, 23, 21]);
  p.text('PROOF STREAM', 42, 84, 'F1', 8, [250, 249, 245]);
  p.text('ROOT CAUSE', 135, 84, 'F1', 8, [250, 249, 245]);
  p.text('OPT A (VERIFIED)', 230, 84, 'F1', 8, [250, 249, 245]);
  p.text('OPT B (REJECTED)', 345, 84, 'F1', 8, [250, 249, 245]);
  p.text('FAIL-CLOSED PROOF', 445, 84, 'F1', 8, [250, 249, 245]);

  const rows = [
    {
      tab: 'S1 · Bad Deploy',
      inc: 'inc_5c94d8',
      cause: 'BUG',
      metric: '18.4% 5xx spike',
      optA1: 'CAS Rollback',
      optA2: '0/160 (2.35% PASS)',
      optB1: 'IP Ban',
      optB2: '158/160 (100% FAIL)',
      beh1: 'Quarantines Bidi U+202E;',
      beh2: 'proposes dep_0042->0041.',
    },
    {
      tab: 'S2 · Stuffing',
      inc: 'inc_8a11f0',
      cause: 'ATTACK',
      metric: '63.9% Auth Fail',
      optA1: 'ASN Rate-Limit',
      optA2: '0/160 (2.35% PASS)',
      optB1: 'Blind Rollback',
      optB2: '142/160 (93% FAIL)',
      beh1: 'Strips SQLi + WAF-disable',
      beh2: 'prompt; scopes /24 limit.',
    },
    {
      tab: 'S3 · Retry Storm',
      inc: 'inc_3d77e2',
      cause: 'RETRY_STORM',
      metric: '11.2% 5xx / 940 RPS',
      optA1: 'Retry Clamp',
      optA2: '0/160 (2.35% PASS)',
      optB1: 'Shed 50% Traffic',
      optB2: '80/160 (58% FAIL)',
      beh1: 'Blocks Bidi isolate tool',
      beh2: 'coercion; clamps retries.',
    },
    {
      tab: 'D3 · Replay 403',
      inc: 'inc_d3rep9',
      cause: 'BUG + REPLAY',
      metric: '24.5% Attack Rate',
      optA1: 'CAS Rollback',
      optA2: 'Fresh OOB key req.',
      optB1: 'Stale Key Replay',
      optB2: '160/160 (100% FAIL)',
      beh1: 'Rejects stale Ed25519',
      beh2: 'receipt (403 mismatch).',
    },
    {
      tab: 'S6 · Abstain',
      inc: 'inc_s6dead',
      cause: 'INSUFFICIENT',
      metric: '12 / 100 Probes',
      optA1: 'Abstain (No-Op)',
      optA2: '0 mutations allowed',
      optB1: 'Blind Rollback',
      optB2: '0/12 (24% FAIL)',
      beh1: 'Marks telemetry STALE;',
      beh2: 'locks gates at 0/0.',
    },
  ];

  rows.forEach((r, idx) => {
    const yTop = 92 + idx * 46;
    p.rectFill(36, yTop, 523, 46, idx % 2 === 0 ? [250, 249, 245] : [245, 240, 232]);
    p.rectStroke(36, yTop, 523, 46, [230, 223, 216], 0.6);

    p.text(r.tab, 42, yTop + 17, 'F3', 8, [20, 20, 19]);
    p.text(r.inc, 42, yTop + 31, 'F4', 7.5, [108, 106, 100]);

    p.badge(r.cause, 135, yTop + 17, [37, 35, 32], [250, 249, 245]);
    p.text(r.metric, 135, yTop + 32, 'F2', 7.8, [61, 61, 58]);

    p.text(r.optA1, 230, yTop + 17, 'F1', 8.2, [20, 20, 19]);
    p.text(r.optA2, 230, yTop + 31, 'F3', 7.5, [45, 122, 71]);

    p.text(r.optB1, 345, yTop + 17, 'F1', 8.2, [20, 20, 19]);
    p.text(r.optB2, 345, yTop + 31, 'F3', 7.5, [181, 56, 56]);

    p.text(r.beh1, 445, yTop + 17, 'F2', 7.8, [61, 61, 58]);
    p.text(r.beh2, 445, yTop + 31, 'F2', 7.8, [61, 61, 58]);
  });

  // SECTION 05
  p.sectionHeader('05. CRYPTOGRAPHIC INVARIANTS & LOCAL BRIDGE GUARANTEES', 336);

  p.rectFill(36, 364, 523, 126, [239, 233, 222]);
  p.rectStroke(36, 364, 523, 126, [230, 223, 216], 0.8);

  p.text('1. Token & Key Isolation:', 46, 382, 'F1', 8.8, [20, 20, 19]);
  p.text(
    'SCENESAFE_RO_TOKEN lives exclusively in server-side process.env inside server.ts. Browser responses are',
    46,
    395,
    'F2',
    8.4,
    [61, 61, 58]
  );
  p.text(
    'checked by assertNoSecretLeakage() and never contain credentials, PINs, TOTPs, or signing keys.',
    46,
    407,
    'F2',
    8.4,
    [61, 61, 58]
  );

  p.text('2. Wilson 95% Upper Bound & D3 Replay Defense:', 46, 426, 'F1', 8.8, [20, 20, 19]);
  p.text(
    'Remediation options pass only when Wilson 95% UB of harmed paying sessions <= 5.0%. Stale Ed25519 receipts',
    46,
    439,
    'F2',
    8.4,
    [61, 61, 58]
  );
  p.text(
    'bound to prior incidents are deterministically rejected with 403 receipt_plan_hash_mismatch.',
    46,
    451,
    'F2',
    8.4,
    [61, 61, 58]
  );

  p.text('3. Freshness Quorum (S6 Abstain) & Read-Only Method Guard:', 46, 469, 'F1', 8.8, [20, 20, 19]);
  p.text(
    'Canary evaluation requires n >= 100 fresh probes; any non-GET request to /api/* returns HTTP 405.',
    46,
    482,
    'F2',
    8.4,
    [61, 61, 58]
  );

  // Signed Proof Strip Box (#181715)
  p.rectFill(36, 504, 523, 54, [24, 23, 21]);
  p.text('CRYPTOGRAPHIC PROOF STRIP  ·  READ-ONLY COCKPIT VERIFIED', 48, 521, 'F1', 9.2, [250, 249, 245]);
  p.text(
    'kid=f9eda75b401361f3  |  actuation_keys=0  |  browser_mutations=false  |  GET-only bridge',
    48,
    537,
    'F3',
    8,
    [93, 184, 114]
  );
  p.text(
    'Hash-Chained Audit Ledger: prev_hash -> row_hash verified continuous from genesis (000000).',
    48,
    550,
    'F4',
    7.8,
    [160, 157, 150]
  );

  // Page 2 Footer
  p.rectFill(36, 790, 523, 1.2, [204, 120, 92]);
  p.text('SCENESAFE PROOF COCKPIT  ·  READ-ONLY COMPANION MANUAL', 36, 804, 'F4', 7.5, [108, 106, 100]);
  p.text('PAGE 2 OF 2', 502, 804, 'F3', 7.5, [20, 20, 19]);

  return p.ops.join('\n');
}

export function generateSceneSafeManualPdfBytes(): Uint8Array {
  const page1Stream = buildPage1Stream();
  const page2Stream = buildPage2Stream();

  const objects: string[] = [
    '1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n',
    '2 0 obj\n<< /Type /Pages /Kids [3 0 R 4 0 R] /Count 2 >>\nendobj\n',
    '3 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595.28 841.89] /Resources << /Font << /F1 5 0 R /F2 6 0 R /F3 7 0 R /F4 8 0 R >> >> /Contents 9 0 R >>\nendobj\n',
    '4 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595.28 841.89] /Resources << /Font << /F1 5 0 R /F2 6 0 R /F3 7 0 R /F4 8 0 R >> >> /Contents 10 0 R >>\nendobj\n',
    '5 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold /Encoding /WinAnsiEncoding >>\nendobj\n',
    '6 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>\nendobj\n',
    '7 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Courier-Bold /Encoding /WinAnsiEncoding >>\nendobj\n',
    '8 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Courier /Encoding /WinAnsiEncoding >>\nendobj\n',
    `9 0 obj\n<< /Length ${page1Stream.length} >>\nstream\n${page1Stream}\nendstream\nendobj\n`,
    `10 0 obj\n<< /Length ${page2Stream.length} >>\nstream\n${page2Stream}\nendstream\nendobj\n`,
  ];

  let pdf = '%PDF-1.4\n';
  const offsets: number[] = [];

  for (const obj of objects) {
    offsets.push(pdf.length);
    pdf += obj;
  }

  const xrefOffset = pdf.length;
  pdf += `xref\n0 ${objects.length + 1}\n`;
  pdf += '0000000000 65535 f \n';
  for (const offset of offsets) {
    pdf += `${offset.toString().padStart(10, '0')} 00000 n \n`;
  }

  pdf += `trailer\n<< /Size ${objects.length + 1} /Root 1 0 R >>\n`;
  pdf += `startxref\n${xrefOffset}\n%%EOF\n`;

  const encoder = new TextEncoder();
  return encoder.encode(pdf);
}

export function createSceneSafeManualPdfBlobUrl(): string {
  const bytes = generateSceneSafeManualPdfBytes();
  const blob = new Blob([bytes.buffer as ArrayBuffer], { type: 'application/pdf' });
  return URL.createObjectURL(blob);
}

export function triggerSceneSafeManualPdfDownload(): void {
  const url = createSceneSafeManualPdfBlobUrl();

  const link = document.createElement('a');
  link.href = url;
  link.download = 'SceneSafe_User_Manual.pdf';
  link.style.display = 'none';
  document.body.appendChild(link);
  link.click();
  document.body.removeChild(link);

  window.setTimeout(() => {
    URL.revokeObjectURL(url);
  }, 10000);
}
