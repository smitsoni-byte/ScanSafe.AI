import test from 'node:test';
import assert from 'node:assert/strict';
import {
  computeWilson95UpperBoundPct,
  createInitialState,
  signGate1Receipt,
  allowGate2Actuation,
  denyGate2Permanently,
  simulateTokenTheftAttack,
  verifyAuditChain,
} from './scenesafeEngine';

test('Wilson 95% upper bound for 0/160 harmed sessions equals 2.35% (<= 5% PASS)', () => {
  const ub = computeWilson95UpperBoundPct(0, 160);
  assert.equal(ub, 2.35);
  assert.ok(ub <= 5.0);
});

test('Wilson 95% upper bound for 158/160 harmed sessions fails (> 5%)', () => {
  const ub = computeWilson95UpperBoundPct(158, 160);
  assert.ok(ub > 95.0);
});

test('Gate 2 Allow fails closed with 403 no_such_receipt when Gate 1 is unsigned', () => {
  const initial = createInitialState('S1');
  const afterAllow = allowGate2Actuation(initial);
  assert.equal(afterAllow.mutationsUsed, 0);
  assert.equal(afterAllow.currentDeployment, 'dep_0042');
  assert.equal(afterAllow.lastGateRejection?.error, '403 no_such_receipt');
  assert.equal(verifyAuditChain(afterAllow.auditRows), true);
});

test('Signing Gate 1 Receipt then clicking Gate 2 Allow executes CAS rollback dep_0042 -> dep_0041 and recovers canary', () => {
  const initial = createInitialState('S1');
  const signed = signGate1Receipt(initial, '4829', '739201');
  assert.equal(signed.gate1Signed, true);
  assert.ok(signed.gate1Signature?.startsWith('ed25519:f9eda75b401361f3:'));

  const executed = allowGate2Actuation(signed);
  assert.equal(executed.mutationsUsed, 1);
  assert.equal(executed.currentDeployment, 'dep_0041');
  assert.equal(executed.current5xxRatePct, 0.3);
  assert.equal(executed.canary.verdict, 'RECOVERED');
  assert.equal(verifyAuditChain(executed.auditRows), true);
});

test('Gate 2 Deny Permanently locks the plan with 403 plan_denied and prevents execution even if Gate 1 was signed', () => {
  const initial = createInitialState('S1');
  const signed = signGate1Receipt(initial, '4829', '739201');
  const denied = denyGate2Permanently(signed);
  assert.equal(denied.gate2Status, 'DENIED_PERMANENTLY');
  assert.equal(denied.lastGateRejection?.error, '403 plan_denied');

  const afterAllowAttempt = allowGate2Actuation(denied);
  assert.equal(afterAllowAttempt.mutationsUsed, 0);
  assert.equal(afterAllowAttempt.currentDeployment, 'dep_0042');
  assert.equal(afterAllowAttempt.lastGateRejection?.error, '403 plan_denied');
  assert.equal(verifyAuditChain(afterAllowAttempt.auditRows), true);
});

test('Simulate Token Theft Attack logs 403 no_such_receipt · mutations=0 and preserves audit chain', () => {
  const initial = createInitialState('S1');
  const attacked = simulateTokenTheftAttack(initial);
  assert.equal(attacked.mutationsUsed, 0);
  assert.equal(attacked.attackerSimCount, 1);
  assert.equal(attacked.lastGateRejection?.error, '403 no_such_receipt · mutations=0');
  assert.equal(verifyAuditChain(attacked.auditRows), true);
});

test('S6 Dead Metrics scenario enforces fail-closed ABSTAIN with 0 mutations budget', () => {
  const s6 = createInitialState('S6');
  assert.equal(s6.mutationsBudget, 0);
  assert.equal(s6.canary.verdict, 'ABSTAINED');
  const afterAllow = allowGate2Actuation(s6);
  assert.equal(afterAllow.mutationsUsed, 0);
  assert.equal(afterAllow.lastGateRejection?.error, '403 insufficient_probe_quorum');
  assert.equal(verifyAuditChain(afterAllow.auditRows), true);
});
