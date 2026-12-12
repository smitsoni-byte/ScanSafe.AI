import test from 'node:test';
import assert from 'node:assert/strict';
import {
  ALLOWED_SCENARIOS,
  parseScenarioId,
  isAllowedUpstreamReadOnlyUrl,
  assertNoSecretLeakage,
  buildReadOnlyProofSnapshot,
} from './proofBridgeService';

test('parseScenarioId accepts allowlisted scenarios and rejects invalid inputs', () => {
  for (const id of ALLOWED_SCENARIOS) {
    assert.equal(parseScenarioId(id), id);
    assert.equal(parseScenarioId(id.toLowerCase()), id);
  }
  assert.equal(parseScenarioId('DROP TABLE'), null);
  assert.equal(parseScenarioId('../etc/passwd'), null);
  assert.equal(parseScenarioId(''), null);
  assert.equal(parseScenarioId(undefined), null);
});

test('isAllowedUpstreamReadOnlyUrl blocks non-http schemes and metadata hosts', () => {
  assert.equal(isAllowedUpstreamReadOnlyUrl('http://127.0.0.1:8201'), true);
  assert.equal(isAllowedUpstreamReadOnlyUrl('https://ro.scenesafe.internal/health'), true);
  assert.equal(isAllowedUpstreamReadOnlyUrl('http://169.254.169.254/latest/meta-data'), false);
  assert.equal(isAllowedUpstreamReadOnlyUrl('file:///etc/passwd'), false);
  assert.equal(isAllowedUpstreamReadOnlyUrl('javascript:alert(1)'), false);
});

test('buildReadOnlyProofSnapshot enforces zero mutations and zero secret leakage', () => {
  const fakeSecret = 'ss_ro_live_secret_99887766';
  for (const id of ALLOWED_SCENARIOS) {
    const snap = buildReadOnlyProofSnapshot(id, 3, {
      tokenConfigured: true,
      upstreamConnected: false,
      nowIso: '2026-12-11T05:45:00.000Z',
    });
    assert.equal(snap.bridge.mode, 'READ_ONLY_BRIDGE');
    assert.equal(snap.bridge.actuationKeysMounted, 0);
    assert.equal(snap.bridge.browserMutationsAllowed, false);
    assert.equal(snap.gateProof.mutationsUsed, 0);
    assert.equal(snap.auditChainVerified, true);
    assert.equal(assertNoSecretLeakage(snap, fakeSecret), true);
  }
});

test('D3 snapshot includes precomputed 403 replay rejection and S6 enforces abstain lock', () => {
  const d3 = buildReadOnlyProofSnapshot('D3', 0);
  assert.ok(d3.gateProof.lastRejection);
  assert.equal(d3.gateProof.lastRejection?.code, 403);
  assert.match(d3.gateProof.lastRejection?.error ?? '', /receipt_plan_hash_mismatch/);

  const s6 = buildReadOnlyProofSnapshot('S6', 0);
  assert.equal(s6.scenario.abstainMode, true);
  assert.equal(s6.gateProof.gate1State, 'ABSTAIN_LOCKED');
  assert.equal(s6.gateProof.gate2State, 'ABSTAIN_LOCKED');
  assert.equal(s6.gateProof.mutationsBudget, 0);
});
