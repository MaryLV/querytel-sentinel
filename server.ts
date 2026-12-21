import 'dotenv/config';
import express, { type NextFunction, type Request, type Response } from 'express';
import fs from 'fs';
import http from 'http';
import path from 'path';
import { fileURLToPath } from 'url';
import { sanitizeDatabaseErrorMessage } from './server/db/config.ts';
import { SecurityDetectionEngine } from './server/detection/detectionEngine.ts';
import {
  resolveTrustProxySetting,
  securityHeadersMiddleware,
} from './server/http/securityMiddleware.ts';
import { createSentinelDataStore } from './server/repositories/createDataStore.ts';
import { createAuthRouter } from './server/routes/authRoutes.ts';
import { createSandboxRouter } from './server/routes/sandboxRoutes.ts';
import { createSentinelRouter } from './server/routes/sentinelRoutes.ts';
import { SentinelService } from './server/services/sentinelService.ts';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

async function bootstrapServer() {
  const app = express();
  const httpServer = http.createServer(app);
  const port = Number(process.env.PORT) || 3000;
  const isProduction = process.env.NODE_ENV === 'production';

  app.disable('x-powered-by');
  app.set('trust proxy', resolveTrustProxySetting());
  app.use(securityHeadersMiddleware);
  app.use(express.json({ limit: '1mb' }));

  // Dependency composition: environment-configured repository -> detection engine -> service -> API router
  const { store: dataStore, startupLabel, close: closeDataStore } =
    await createSentinelDataStore();
  const detectionEngine = new SecurityDetectionEngine();
  const sentinelService = new SentinelService(dataStore, detectionEngine, undefined, {
    requireExplicitActor: true,
  });

  app.use('/api/v1/auth', createAuthRouter(dataStore));
  app.use('/api/v1', createSentinelRouter(sentinelService));
  app.use('/api/sandbox', createSandboxRouter(sentinelService));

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
    console.error('[Querytel Sentinel API Error]', sanitizeDatabaseErrorMessage(err));
    res.status(500).json({ ok: false, error: 'Internal server error.' });
  });

  let shuttingDown = false;
  const handleShutdown = (signal: string) => {
    if (shuttingDown) return;
    shuttingDown = true;
    console.log(`[Querytel Sentinel] Received ${signal}; closing server and storage pool...`);
    httpServer.close(() => {
      void closeDataStore()
        .catch((err) => {
          console.error('[Querytel Sentinel] Error closing storage pool:', sanitizeDatabaseErrorMessage(err));
        })
        .finally(() => {
          process.exit(0);
        });
    });
  };
  process.once('SIGTERM', () => handleShutdown('SIGTERM'));
  process.once('SIGINT', () => handleShutdown('SIGINT'));

  httpServer.listen(port, '0.0.0.0', () => {
    console.log(
      `[Querytel Sentinel] Server running on http://0.0.0.0:${port} (mode: ${startupLabel})`,
    );
  });
}

bootstrapServer().catch((err) => {
  console.error('[Querytel Sentinel] Failed to start server:', sanitizeDatabaseErrorMessage(err));
  process.exit(1);
});
