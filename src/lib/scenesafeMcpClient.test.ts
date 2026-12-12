import test from 'node:test';
import assert from 'node:assert/strict';
import {
  ScenesafeRoMcpManager,
  verifyRepoProofDocument,
} from './scenesafeMcpClient.ts';
import { assertNoSecretLeakage } from './proofBridgeService.ts';

test('verifyRepoProofDocument verifies Ed25519 signature of synced PROOF.md', () => {
  const proof = verifyRepoProofDocument();
  assert.equal(proof.present, true);
  assert.equal(proof.signatureVerified, true);
  assert.ok(proof.commitSha.length >= 7);
  assert.ok(proof.checks.length >= 4);
  assert.ok(proof.checks.every((c) => c.verdict === 'PASS'));
});

test('ScenesafeRoMcpManager boots real Python scenesafe-ro server and serves live MCP read-only tools', async () => {
  const manager = new ScenesafeRoMcpManager({ preferredPort: 8311 });
  try {
    const status = await manager.getLiveStatus(true);
    assert.equal(status.connected, true);
    assert.equal(status.catalogVerified, true);
    assert.equal(status.serverName, 'scenesafe-ro');
    assert.equal(status.tools.length, 8);
    assert.ok(status.tools.every((t) => t.readOnly === true));

    const bundle = await manager.fetchIncidentMcpBundle('inc_5c94d8');
    assert.ok(bundle);
    assert.equal(bundle.incidentId, 'inc_5c94d8');
    assert.equal(bundle.verifyEvidence?.vault_ok, true);
    assert.ok(bundle.plans.length >= 1);
    assert.ok(bundle.primaryPlanDetail);
    assert.ok(bundle.executiveReport?.markdown.includes('inc_5c94d8'));

    // Security invariant: ephemeral bearer token must never appear in status or bundle payloads
    const tok = manager.getBearerTokenForLeakCheck();
    assert.equal(assertNoSecretLeakage({ status, bundle }, tok), true);
  } finally {
    manager.stop();
  }
});
