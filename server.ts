import 'dotenv/config';
import express, { type Request, type Response } from 'express';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { createProofBridgeApp } from './src/lib/proofBridgeApp.ts';
import { ScenesafeRoMcpManager } from './src/lib/scenesafeMcpClient.ts';
import { isBackendAvailable } from './src/lib/scenesafeBackendAdapter.ts';

export { createProofBridgeApp };

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const PORT = Number(process.env.PORT || 3000);
const DIST_INDEX_PATH = path.resolve(__dirname, 'dist', 'index.html');
const IS_PROD =
  process.env.NODE_ENV === 'production' ||
  (process.env.NODE_ENV !== 'development' && fs.existsSync(DIST_INDEX_PATH));

const RO_UPSTREAM_URL = (process.env.SCENESAFE_RO_URL || '').trim();
const RO_BEARER_TOKEN = (process.env.SCENESAFE_RO_TOKEN || '').trim();

const mcpManager = new ScenesafeRoMcpManager({
  externalUrl: RO_UPSTREAM_URL,
  bearerToken: RO_BEARER_TOKEN,
});

async function startServer() {
  const app = createProofBridgeApp({ mcpManager });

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

if (!process.env.VERCEL) {
  startServer();
}
