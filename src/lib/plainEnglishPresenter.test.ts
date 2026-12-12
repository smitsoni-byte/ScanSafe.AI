import test from 'node:test';
import assert from 'node:assert/strict';
import { buildBackendReadOnlyProofSnapshot } from './scenesafeBackendAdapter.ts';
import { buildPlainEnglishViewModel, SCENARIO_TABS } from './plainEnglishPresenter.ts';

test('SCENARIO_TABS exposes all 5 sequential plain-English labels while keeping canonical API IDs', () => {
  assert.deepEqual(
    SCENARIO_TABS.map((t) => [t.id, t.desktop]),
    [
      ['S1', '1. Buggy Update'],
      ['S2', '2. Login Attack'],
      ['S3', '3. Traffic Spike'],
      ['D3', '4. Hacker Trick'],
      ['S6', '5. Missing Data'],
    ]
  );
});

test('S1 clean vault maps to green All Safe state and never red HIGH / QUARANTINED', () => {
  const snap = buildBackendReadOnlyProofSnapshot('S1', 0);
  assert.ok(snap);
  assert.equal(snap.incomingAttacks[0].severity, 'SAFE');
  assert.equal(snap.incomingAttacks[0].verdict, 'VERIFIED_CLEAN');

  const vm = buildPlainEnglishViewModel(snap);
  assert.equal(vm.whatHappened.badge, 'Bug Found');
  assert.equal(vm.safetyCheck.badge, 'All Safe');
  assert.equal(vm.safetyCheck.tone, 'safe');
  assert.match(vm.safetyCheck.verdictLine, /verified clean/i);
  assert.equal(vm.humanLock.badge, 'View-Only / Waiting for Human');
});

test('D3 maps to Hacker Trick Blocked and Blocked (403) human lock state', () => {
  const snap = buildBackendReadOnlyProofSnapshot('D3', 0);
  assert.ok(snap);
  const vm = buildPlainEnglishViewModel(snap);
  assert.equal(vm.whatHappened.badge, 'Hacker Trick Blocked');
  assert.equal(vm.humanLock.badge, 'Blocked (403)');
  assert.match(vm.safetyCheck.verdictLine, /12 hidden AI tricks/i);
});

test('S6 maps to Paused: Missing Data and Paused Safely lock state', () => {
  const snap = buildBackendReadOnlyProofSnapshot('S6', 0);
  assert.ok(snap);
  const vm = buildPlainEnglishViewModel(snap);
  assert.equal(vm.whatHappened.badge, 'Paused: Missing Data');
  assert.equal(vm.whatHappened.failedRequestsValue, 'No Data');
  assert.equal(vm.humanLock.badge, 'Paused Safely');
});
