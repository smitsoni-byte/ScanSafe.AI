import { createProofBridgeApp } from '../src/lib/proofBridgeApp.ts';

// Vercel Serverless Function entrypoint for all read-only /api/proof/* routes.
const app = createProofBridgeApp();

export default app;
