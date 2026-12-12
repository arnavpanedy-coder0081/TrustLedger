import { createApp } from './app.js';
import { PostgresAuditStore } from '@role-audit/postgres';
import { ConfigurationError, defaultLogger, redactDatabaseUrl } from '@role-audit/core';

const port = process.env.PORT ? parseInt(process.env.PORT, 10) : 3000;

async function bootstrap() {
  let pgStore: PostgresAuditStore | undefined;
  if (process.env.DATABASE_URL) {
    defaultLogger.info('Connecting to PostgreSQL', {
      databaseUrl: redactDatabaseUrl(process.env.DATABASE_URL)
    });
    pgStore = new PostgresAuditStore({ connectionString: process.env.DATABASE_URL });
    const applied = await pgStore.runMigrations();
    defaultLogger.info('PostgreSQL migrations complete', { applied });
  }

  const allowInsecureDemoIdentity = process.env.ALLOW_INSECURE_DEMO_IDENTITY === 'true';
  if (allowInsecureDemoIdentity && process.env.NODE_ENV === 'production') {
    throw new ConfigurationError(
      'Refusing to start: ALLOW_INSECURE_DEMO_IDENTITY=true is forbidden in production'
    );
  }
  if (allowInsecureDemoIdentity) {
    defaultLogger.warn(
      'ALLOW_INSECURE_DEMO_IDENTITY is enabled; caller-controlled x-user-* headers are trusted for local development only'
    );
  }

  const { app, auditEngine } = createApp({
    store: pgStore,
    allowInsecureDemoIdentity,
    jwtSecret: process.env.JWT_SECRET,
    checkpointSecret: process.env.CHECKPOINT_SIGNING_SECRET,
    pseudonymizationKey: process.env.MASKING_PSEUDONYMIZATION_KEY
  });

  const server = app.listen(port, () => {
    defaultLogger.info('TrustLedger Express Reference Server started', {
      port,
      docs: `http://localhost:${port}/docs`,
      openapi: `http://localhost:${port}/openapi.json`,
      health: `http://localhost:${port}/health`
    });
  });

  const shutdown = async (signal: string) => {
    defaultLogger.info('Graceful shutdown initiated', { signal });
    await auditEngine.close();
    server.close(async () => {
      if (pgStore) {
        await pgStore.close();
      }
      process.exit(0);
    });
  };

  process.on('SIGTERM', () => void shutdown('SIGTERM'));
  process.on('SIGINT', () => void shutdown('SIGINT'));
}

bootstrap().catch((err) => {
  defaultLogger.error('Failed to start reference server', { error: err });
  process.exit(1);
});
