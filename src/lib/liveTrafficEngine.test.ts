import test from 'node:test';
import assert from 'node:assert/strict';
import {
  getInitialGraphPoints,
  getInitialIncomingAttacks,
  getInitialLiveTraffic,
  generateNextLiveTrafficPacket,
  createInitialState,
  signGate1Receipt,
  allowGate2Actuation,
} from './liveTrafficEngine';

test('getInitialGraphPoints returns valid time-series points and drops error rate when recovered', () => {
  const activePts = getInitialGraphPoints('S1', false);
  const recoveredPts = getInitialGraphPoints('S1', true);
  assert.equal(activePts.length, 5);
  assert.equal(recoveredPts.length, 5);
  assert.ok(activePts[4].error5xxPct > 10);
  assert.ok(recoveredPts[4].error5xxPct <= 1.0);
});

test('getInitialIncomingAttacks returns classified attack vectors for each scenario', () => {
  const s1Attacks = getInitialIncomingAttacks('S1');
  const s2Attacks = getInitialIncomingAttacks('S2');
  assert.ok(s1Attacks.length >= 2);
  assert.equal(s1Attacks[0].verdict, 'QUARANTINED');
  assert.equal(s2Attacks[0].attackType, 'Distributed Credential Stuffing');
});

test('generateNextLiveTrafficPacket emits healthy 200 OK packets after approval execution', () => {
  const state = createInitialState('S1');
  const signed = signGate1Receipt(state, '4829', '739201');
  const executed = allowGate2Actuation(signed);
  const isRecovered = executed.gate2Status === 'ALLOWED_EXECUTED';
  assert.equal(isRecovered, true);

  const pkt = generateNextLiveTrafficPacket('S1', isRecovered, 12);
  assert.equal(pkt.statusCode, 200);
  assert.equal(pkt.trafficClass, 'PAYING_SESSION');

  const initialPkts = getInitialLiveTraffic('S1', false);
  assert.ok(initialPkts.some((p) => p.statusCode === 502));
});
