import 'dotenv/config';
import express, { type Request, type Response, type NextFunction } from 'express';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  ALLOWED_SCENARIOS,
  assertNoSecretLeakage,
  buildReadOnlyProofSnapshot,
  parseScenarioId,
} from './src/lib/proofBridgeService.ts';
import {
  buildBackendProofReport,
  buildBackendReadOnlyProofSnapshot,
  isBackendAvailable,
  listBackendIncidents,
} from './src/lib/scenesafeBackendAdapter.ts';
import {
  ScenesafeRoMcpManager,
  verifyRepoProofDocument,
} from './src/lib/scenesafeMcpClient.ts';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const PORT = Number(process.env.PORT || 3000);
const DIST_INDEX_PATH = path.resolve(__dirname, 'dist', 'index.html');
const IS_PROD =
  process.env.NODE_ENV === 'production' ||
  (process.env.NODE_ENV !== 'development' && fs.existsSync(DIST_INDEX_PATH));

// Server-side-only read-only configuration.
// NEVER exposed to browser bundles or JSON responses.
const RO_UPSTREAM_URL = (process.env.SCENESAFE_RO_URL || '').trim();
const RO_BEARER_TOKEN = (process.env.SCENESAFE_RO_TOKEN || '').trim();

const mcpManager = new ScenesafeRoMcpManager({
  externalUrl: RO_UPSTREAM_URL,
  bearerToken: RO_BEARER_TOKEN,
});

function checkNoSecretLeak(payload: unknown): boolean {
  return (
    assertNoSecretLeakage(payload, RO_BEARER_TOKEN) &&
    assertNoSecretLeakage(payload, mcpManager.getBearerTokenForLeakCheck())
  );
}

export function createProofBridgeApp() {
  const app = express();
  app.disable('x-powered-by');

  // Strict security & read-only headers for all /api/* routes
  app.use('/api', (req: Request, res: Response, next: NextFunction) => {
    res.setHeader('Cache-Control', 'no-store');
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('X-SceneSafe-Bridge-Mode', 'READ_ONLY');

    // Enforce strict read-only boundary: reject every mutating HTTP verb
    if (req.method !== 'GET' && req.method !== 'HEAD') {
      res.status(405).json({
        error: 'read_only_bridge_no_mutations',
        message:
          'This local proof bridge is strictly read-only. Agent actions and Gate 1/2 approvals remain in TrueForge Chat UI.',
        allowedMethods: ['GET'],
      });
      return;
    }
    next();
  });

  app.get('/api/proof/health', async (_req: Request, res: Response) => {
    const backendConnected = isBackendAvailable();
    const mcpStatus = await mcpManager.getLiveStatus();
    const upstreamConnected = mcpStatus.connected;
    const incidents = backendConnected ? listBackendIncidents() : [];
    const repoProof = verifyRepoProofDocument();

    const payload = {
      status: 'ok',
      mode: 'READ_ONLY_BRIDGE',
      dataSource: upstreamConnected
        ? 'SCENESAFE_RO_MCP'
        : backendConnected
        ? 'SCENESAFE_SQLITE_VAULT'
        : 'OFFLINE_FIXTURE',
      backendConnected,
      upstreamConnected,
      tokenLocation: 'SERVER_PROCESS_ENV_ONLY',
      tokenConfigured: RO_BEARER_TOKEN.length > 0 || mcpStatus.managedProcess,
      actuationKeysMounted: 0,
      browserMutationsAllowed: false,
      allowedScenarios: ALLOWED_SCENARIOS,
      gate2Protocol: 'X-SceneSafe-Gate2-Approval (per-call Ed25519 capability, 60s TTL)',
      mcp: {
        connected: mcpStatus.connected,
        managedProcess: mcpStatus.managedProcess,
        serverName: mcpStatus.serverName,
        serverVersion: mcpStatus.serverVersion,
        protocolVersion: mcpStatus.protocolVersion,
        catalogVerified: mcpStatus.catalogVerified,
        tools: mcpStatus.tools,
      },
      repoProof,
      incidents,
    };

    if (!checkNoSecretLeak(payload)) {
      res.status(500).json({ error: 'secret_boundary_violation_blocked' });
      return;
    }
    res.json(payload);
  });

  app.get('/api/proof/snapshot', async (req: Request, res: Response) => {
    const rawScenario = req.query.scenario ?? 'S1';
    const scenarioId = parseScenarioId(rawScenario);
    if (!scenarioId) {
      res.status(400).json({
        error: 'invalid_scenario',
        allowedScenarios: ALLOWED_SCENARIOS,
      });
      return;
    }

    const rawTick = Number(req.query.tick ?? 0);
    const safeTick =
      Number.isFinite(rawTick) && rawTick >= 0 && rawTick <= 100000
        ? Math.floor(rawTick)
        : 0;

    const mcpStatus = await mcpManager.getLiveStatus();
    const upstreamConnected = mcpStatus.connected;

    const backendSnapshot = buildBackendReadOnlyProofSnapshot(scenarioId, safeTick, {
      tokenConfigured: RO_BEARER_TOKEN.length > 0 || mcpStatus.managedProcess,
      upstreamConnected,
    });

    const snapshot =
      backendSnapshot ||
      buildReadOnlyProofSnapshot(scenarioId, safeTick, {
        tokenConfigured: RO_BEARER_TOKEN.length > 0 || mcpStatus.managedProcess,
        upstreamConnected,
      });

    if (!checkNoSecretLeak(snapshot)) {
      res.status(500).json({ error: 'secret_boundary_violation_blocked' });
      return;
    }

    res.json(snapshot);
  });

  app.get('/api/proof/audit', async (req: Request, res: Response) => {
    const rawScenario = req.query.scenario ?? 'S1';
    const scenarioId = parseScenarioId(rawScenario);
    if (!scenarioId) {
      res.status(400).json({
        error: 'invalid_scenario',
        allowedScenarios: ALLOWED_SCENARIOS,
      });
      return;
    }

    const mcpStatus = await mcpManager.getLiveStatus();
    const snapshot =
      buildBackendReadOnlyProofSnapshot(scenarioId, 0, {
        tokenConfigured: RO_BEARER_TOKEN.length > 0 || mcpStatus.managedProcess,
        upstreamConnected: mcpStatus.connected,
      }) ||
      buildReadOnlyProofSnapshot(scenarioId, 0, {
        tokenConfigured: RO_BEARER_TOKEN.length > 0 || mcpStatus.managedProcess,
        upstreamConnected: mcpStatus.connected,
      });

    const payload = {
      scenarioId,
      incidentId: snapshot.scenario.incidentId,
      dataSource: snapshot.bridge.dataSource || 'OFFLINE_FIXTURE',
      auditChainVerified: snapshot.auditChainVerified,
      rows: snapshot.auditRows,
    };

    if (!checkNoSecretLeak(payload)) {
      res.status(500).json({ error: 'secret_boundary_violation_blocked' });
      return;
    }

    res.json(payload);
  });

  app.get('/api/proof/report', async (req: Request, res: Response) => {
    const rawScenario = req.query.scenario ?? 'S1';
    const scenarioId = parseScenarioId(rawScenario);
    if (!scenarioId) {
      res.status(400).json({
        error: 'invalid_scenario',
        allowedScenarios: ALLOWED_SCENARIOS,
      });
      return;
    }

    const report = buildBackendProofReport(scenarioId);
    if (!report) {
      res.status(503).json({
        error: 'backend_vault_unavailable',
        message: 'Integrated scenesafe-incident-agent database is not seeded.',
      });
      return;
    }

    const mcpLive = await mcpManager.fetchIncidentMcpBundle(report.incidentId);
    const repoProof = verifyRepoProofDocument();
    const payload = {
      ...report,
      mcpLive,
      repoProof,
    };

    if (!checkNoSecretLeak(payload)) {
      res.status(500).json({ error: 'secret_boundary_violation_blocked' });
      return;
    }

    res.json(payload);
  });

  app.get('/api/proof/mcp', async (req: Request, res: Response) => {
    const rawScenario = req.query.scenario ?? 'S1';
    const scenarioId = parseScenarioId(rawScenario);
    if (!scenarioId) {
      res.status(400).json({
        error: 'invalid_scenario',
        allowedScenarios: ALLOWED_SCENARIOS,
      });
      return;
    }

    const report = buildBackendProofReport(scenarioId);
    const mcpStatus = await mcpManager.getLiveStatus();
    const incidentId = report?.incidentId || 'inc_5c94d8';
    const bundle = mcpStatus.connected
      ? await mcpManager.fetchIncidentMcpBundle(incidentId)
      : null;

    const payload = {
      scenarioId,
      incidentId,
      status: {
        connected: mcpStatus.connected,
        managedProcess: mcpStatus.managedProcess,
        serverName: mcpStatus.serverName,
        serverVersion: mcpStatus.serverVersion,
        protocolVersion: mcpStatus.protocolVersion,
        catalogVerified: mcpStatus.catalogVerified,
        tools: mcpStatus.tools,
      },
      bundle,
      repoProof: verifyRepoProofDocument(),
    };

    if (!checkNoSecretLeak(payload)) {
      res.status(500).json({ error: 'secret_boundary_violation_blocked' });
      return;
    }

    res.json(payload);
  });

  return app;
}

async function startServer() {
  const app = createProofBridgeApp();

  // Start the local read-only Python scenesafe-ro MCP server in the background
  // so port 3000 binds immediately while live MCP tools come online.
  const mcpReadyPromise = mcpManager.ensureStarted();

  const shutdown = () => {
    mcpManager.stop();
  };
  process.on('exit', shutdown);
  process.on('SIGINT', () => {
    shutdown();
    process.exit(0);
  });
  process.on('SIGTERM', () => {
    shutdown();
    process.exit(0);
  });

  if (!IS_PROD) {
    const { createServer: createViteServer } = await import('vite');
    const vite = await createViteServer({
      server: { middlewareMode: true, allowedHosts: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distDir = path.resolve(__dirname, 'dist');
    app.use(express.static(distDir));
    app.get('*', (_req: Request, res: Response) => {
      const indexHtml = path.join(distDir, 'index.html');
      if (fs.existsSync(indexHtml)) {
        res.sendFile(indexHtml);
      } else {
        res.status(404).send('Build output not found. Run npm run build first.');
      }
    });
  }

  app.listen(PORT, '0.0.0.0', () => {
    void mcpReadyPromise.then((mcpUp) => {
      const modeLabel = mcpUp
        ? 'Live Python scenesafe-ro MCP + Ed25519 Vault (READ-ONLY)'
        : isBackendAvailable()
        ? 'scenesafe.db + Ed25519 Vault (READ-ONLY)'
        : 'Offline Fixture (READ-ONLY)';
      console.log(
        `[scenesafe-ro-bridge] Listening on http://0.0.0.0:${PORT} (${modeLabel} | actuation_keys=0)`
      );
    });
  });
}

startServer();
