import test from 'node:test';
import assert from 'node:assert/strict';
import {
  buildBackendReadOnlyProofSnapshot,
  buildBackendProofReport,
  isBackendAvailable,
  listBackendIncidents,
  safeResolveUnder,
  verifyIncidentVault,
  resolveBackendDir,
} from './scenesafeBackendAdapter';
import { ALLOWED_SCENARIOS, assertNoSecretLeakage } from './proofBridgeService';

test('integrated scenesafe-incident-agent backend is present and exposes seeded incidents', () => {
  assert.equal(isBackendAvailable(), true);
  const incidents = listBackendIncidents();
  assert.ok(incidents.length >= 5);
  const ids = new Set(incidents.map((i) => i.incidentId));
  assert.equal(ids.has('inc_5c94d8'), true);
  assert.equal(ids.has('inc_dbc25e'), true);
  assert.equal(ids.has('inc_6dadc5'), true);
  assert.equal(ids.has('inc_7e9e1d'), true);
});

test('all 7 cryptographic vault checks (Ed25519 signature, hashes, chain, checkpoint) pass for every UI scenario', () => {
  const root = resolveBackendDir();
  for (const sc of ALLOWED_SCENARIOS) {
    const snap = buildBackendReadOnlyProofSnapshot(sc, 0);
    assert.ok(snap, `snapshot should load for ${sc}`);
    assert.equal(snap.bridge.dataSource, 'SCENESAFE_SQLITE_VAULT');
    assert.equal(snap.bridge.actuationKeysMounted, 0);
    assert.equal(snap.bridge.browserMutationsAllowed, false);
    assert.ok(snap.vaultProof, `vaultProof missing for ${sc}`);
    assert.equal(snap.vaultProof.verified, true, `vault should verify for ${sc}`);
    assert.equal(snap.vaultProof.checksPassed, 7);
    assert.equal(snap.vaultProof.checksTotal, 7);
    assert.equal(snap.auditChainVerified, true, `audit chain should verify for ${sc}`);
    assert.equal(snap.graphPoints.length, 5);
    assert.equal(assertNoSecretLeakage(snap, 'dummy_server_token_123456'), true);
  }

  // Reject tampered/invalid incident IDs cleanly
  const bad = verifyIncidentVault(root, '../etc/passwd');
  assert.equal(bad.ok, false);
});

test('D3 (mapped to real S5 inc_6dadc5) surfaces real quarantined prompt injections, rejected raw lines, and 403 no_such_receipt audit proof', () => {
  const snap = buildBackendReadOnlyProofSnapshot('D3', 0);
  assert.ok(snap);
  assert.equal(snap.scenario.incidentId, 'inc_6dadc5');
  assert.equal(snap.vaultProof?.recordsFlagged, 12);
  assert.equal(snap.vaultProof?.recordsRejected, 7);
  assert.equal(snap.gateProof.lastRejection?.code, 403);
  assert.match(snap.gateProof.lastRejection?.error || '', /no_such_receipt/);
  assert.ok(snap.incomingAttacks.some((a) => a.hitCount === 12 && a.verdict === 'QUARANTINED'));
  assert.ok(snap.incomingAttacks.some((a) => a.hitCount === 7));
});

test('S6 (inc_7e9e1d) enforces fail-closed ABSTAIN with 0 plans and 0 mutation budget', () => {
  const report = buildBackendProofReport('S6');
  assert.ok(report);
  assert.equal(report.incidentId, 'inc_7e9e1d');
  assert.equal(report.vaultVerification.ok, true);
  assert.equal(report.snapshot.scenario.abstainMode, true);
  assert.equal(report.snapshot.scenario.rootCause, 'INSUFFICIENT_EVIDENCE');
  assert.equal(report.snapshot.gateProof.mutationsBudget, 0);
  assert.equal(report.snapshot.gateProof.gate1State, 'ABSTAIN_LOCKED');
  assert.equal(report.snapshot.gateProof.gate2State, 'ABSTAIN_LOCKED');
});

test('safeResolveUnder blocks directory traversal outside backend root', () => {
  const root = resolveBackendDir();
  assert.throws(() => safeResolveUnder(root, '..', '..', 'etc', 'passwd'), /path_traversal_blocked/);
});
