import 'dotenv/config';
import express, { type NextFunction, type Request, type Response } from 'express';
import fs from 'fs';
import http from 'http';
import path from 'path';
import { fileURLToPath } from 'url';
import { SecurityDetectionEngine } from './server/detection/detectionEngine.ts';
import { SimulatedSentinelRepository } from './server/repositories/simulated/SimulatedSentinelRepository.ts';
import { createSentinelRouter } from './server/routes/sentinelRoutes.ts';
import { SentinelService } from './server/services/sentinelService.ts';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

async function bootstrapServer() {
  const app = express();
  const httpServer = http.createServer(app);
  const port = Number(process.env.PORT) || 3000;
  const isProduction = process.env.NODE_ENV === 'production';

  app.use(express.json({ limit: '1mb' }));

  // Dependency composition: replaceable repository -> detection engine -> service -> API router
  const dataStore = new SimulatedSentinelRepository();
  const detectionEngine = new SecurityDetectionEngine();
  const sentinelService = new SentinelService(dataStore, detectionEngine);

  app.use('/api/v1', createSentinelRouter(sentinelService));

  // Ensure unknown API endpoints return structured JSON rather than SPA HTML
  app.use('/api', (_req: Request, res: Response) => {
    res.status(404).json({ ok: false, error: 'API endpoint not found.' });
  });

  if (!isProduction) {
    const { createServer: createViteServer } = await import('vite');
    const vite = await createViteServer({
      server: {
        middlewareMode: true,
        ws:
          process.env.DISABLE_HMR === 'true'
            ? false
            : { server: httpServer },
      },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distDir = path.resolve(__dirname, 'dist');
    if (fs.existsSync(distDir)) {
      app.use(express.static(distDir));
      app.get('*', (_req: Request, res: Response) => {
        res.sendFile(path.join(distDir, 'index.html'));
      });
    }
  }

  // Centralized Express error boundary
  app.use((err: unknown, _req: Request, res: Response, _next: NextFunction) => {
    const message = err instanceof Error ? err.message : 'Unexpected server error.';
    console.error('[Querytel Sentinel API Error]', message);
    res.status(500).json({ ok: false, error: 'Internal server error.' });
  });

  httpServer.listen(port, '0.0.0.0', () => {
    console.log(
      `[Querytel Sentinel] Server running on http://0.0.0.0:${port} (mode: SIMULATED_ONLY)`,
    );
  });
}

bootstrapServer().catch((err) => {
  console.error('[Querytel Sentinel] Failed to start server:', err);
  process.exit(1);
});
