import 'dotenv/config';
import { pathToFileURL } from 'node:url';
import {
  hashPassword,
  normalizeEmail,
  validateEmailFormat,
  validatePasswordForProvisioning,
} from '../auth/password.ts';
import { PostgresAuthRepository } from '../repositories/postgres/PostgresAuthRepository.ts';
import { closePostgresPool, createPostgresPool, verifyPostgresConnection } from './client.ts';
import {
  resolveMigrationDatabaseConfig,
  sanitizeDatabaseErrorMessage,
} from './config.ts';

export interface ParsedProvisionArgs {
  analystId: string;
  emailNormalized: string;
  isActive: boolean;
  passwordStdin: boolean;
}

const FORBIDDEN_PASSWORD_FLAGS = new Set(['-p', '--password', '--pass', '--pwd']);

/**
 * Parses CLI flags for account provisioning.
 * Strictly rejects passing passwords via command-line arguments so secrets
 * cannot appear in shell history or process listings.
 */
export function parseProvisionArgs(argv: readonly string[]): ParsedProvisionArgs {
  let analystId = '';
  let rawEmail = '';
  let isActive = true;
  let passwordStdin = false;

  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i] ?? '';
    const eqIndex = arg.indexOf('=');
    const flag = eqIndex === -1 ? arg : arg.slice(0, eqIndex);

    if (FORBIDDEN_PASSWORD_FLAGS.has(flag)) {
      throw new Error(
        'Passing passwords as command-line arguments is prohibited. Use a hidden interactive prompt, --password-stdin, or the SENTINEL_PROVISION_PASSWORD environment variable.',
      );
    }

    if (flag === '--inactive') {
      isActive = false;
      continue;
    }

    if (flag === '--password-stdin') {
      passwordStdin = true;
      continue;
    }

    if (flag === '--analyst-id') {
      const value = eqIndex === -1 ? (argv[i + 1] ?? '') : arg.slice(eqIndex + 1);
      if (eqIndex === -1) i += 1;
      analystId = value.trim();
      continue;
    }

    if (flag === '--email') {
      const value = eqIndex === -1 ? (argv[i + 1] ?? '') : arg.slice(eqIndex + 1);
      if (eqIndex === -1) i += 1;
      rawEmail = value;
      continue;
    }

    if (flag === '--help' || flag === '-h') {
      throw new Error(
        'Usage: tsx server/db/cliCreateAuthAccount.ts --analyst-id <id> --email <email> [--password-stdin] [--inactive]',
      );
    }

    throw new Error(`Unknown option: ${flag}`);
  }

  if (!analystId || !/^[a-zA-Z0-9._:-]{2,128}$/.test(analystId)) {
    throw new Error(
      'Missing or invalid --analyst-id. Expected an existing analyst identifier (2-128 characters).',
    );
  }

  const emailNormalized = normalizeEmail(rawEmail);
  if (!validateEmailFormat(emailNormalized)) {
    throw new Error('Missing or invalid --email address.');
  }

  return {
    analystId,
    emailNormalized,
    isActive,
    passwordStdin,
  };
}

function readPasswordFromStdin(): Promise<string> {
  return new Promise((resolve, reject) => {
    const chunks: Buffer[] = [];
    process.stdin.on('data', (chunk: Buffer | string) => {
      chunks.push(typeof chunk === 'string' ? Buffer.from(chunk, 'utf8') : chunk);
    });
    process.stdin.once('error', reject);
    process.stdin.once('end', () => {
      const raw = Buffer.concat(chunks).toString('utf8');
      resolve(raw.replace(/\r?\n$/, ''));
    });
    process.stdin.resume();
  });
}

function promptHiddenPassword(promptText: string): Promise<string> {
  return new Promise((resolve, reject) => {
    if (!process.stdin.isTTY || typeof process.stdin.setRawMode !== 'function') {
      reject(
        new Error(
          'Interactive hidden password prompt requires a TTY. Use --password-stdin or SENTINEL_PROVISION_PASSWORD instead.',
        ),
      );
      return;
    }

    process.stdout.write(promptText);
    const stdin = process.stdin;
    const wasRaw = Boolean(stdin.isRaw);
    let value = '';

    const cleanup = () => {
      stdin.removeListener('data', onData);
      stdin.setRawMode(wasRaw);
      stdin.pause();
    };

    const onData = (chunk: Buffer) => {
      const text = chunk.toString('utf8');
      for (const ch of text) {
        if (ch === '\r' || ch === '\n') {
          cleanup();
          process.stdout.write('\n');
          resolve(value);
          return;
        }
        if (ch === '\u0003') {
          cleanup();
          process.stdout.write('\n');
          reject(new Error('Password prompt cancelled.'));
          return;
        }
        if (ch === '\u007f' || ch === '\b') {
          value = value.slice(0, -1);
          continue;
        }
        value += ch;
      }
    };

    stdin.setRawMode(true);
    stdin.resume();
    stdin.on('data', onData);
  });
}

async function resolveProvisionPassword(
  args: ParsedProvisionArgs,
  env: Record<string, string | undefined>,
): Promise<string> {
  if (args.passwordStdin) {
    return readPasswordFromStdin();
  }
  const envPassword = env.SENTINEL_PROVISION_PASSWORD;
  if (typeof envPassword === 'string' && envPassword.length > 0) {
    return envPassword;
  }
  return promptHiddenPassword('Enter password for analyst account (hidden): ');
}

async function main(): Promise<void> {
  const args = parseProvisionArgs(process.argv.slice(2));
  const password = await resolveProvisionPassword(args, process.env);

  const policyError = validatePasswordForProvisioning(password);
  if (policyError) {
    throw new Error(policyError);
  }

  // Account provisioning strictly requires MIGRATION_DATABASE_URL (querytel_migrator).
  // Runtime `querytel_app` has SELECT-only privileges on auth_credentials.
  const config = resolveMigrationDatabaseConfig(process.env);
  const redactedTarget = config.postgres.redactedUrl;
  const pool = createPostgresPool(config.postgres);

  try {
    await verifyPostgresConnection(pool);
    const passwordHash = await hashPassword(password);

    const client = await pool.connect();
    try {
      await client.query('BEGIN');

      const analystResult = await client.query<{ id: string; role: string }>(
        'SELECT id, role FROM analysts WHERE id = $1 LIMIT 1',
        [args.analystId],
      );
      if (analystResult.rows.length === 0) {
        throw new Error(`Analyst "${args.analystId}" does not exist in analysts table.`);
      }

      const authRepo = new PostgresAuthRepository(client);
      const existingById = await authRepo.findCredentialByAnalystId(args.analystId);
      if (existingById) {
        throw new Error(
          `Credentials already exist for analyst "${args.analystId}". Refusing to overwrite existing account.`,
        );
      }

      const existingByEmail = await authRepo.findCredentialByEmail(args.emailNormalized);
      if (existingByEmail) {
        throw new Error(
          'An authentication credential with that email address already exists. Refusing to overwrite.',
        );
      }

      const created = await authRepo.createCredential({
        analystId: args.analystId,
        emailNormalized: args.emailNormalized,
        passwordHash,
        isActive: args.isActive,
      });

      await client.query('COMMIT');
      console.log(
        `[Querytel Sentinel Auth Provision] Target: ${redactedTarget} | Created credential for analyst=${created.analystId} active=${created.isActive}`,
      );
    } catch (err) {
      try {
        await client.query('ROLLBACK');
      } catch {
        // Preserve original provisioning error.
      }
      throw err;
    } finally {
      client.release();
    }
  } finally {
    await closePostgresPool(pool);
  }
}

const isDirectEntry =
  typeof process.argv[1] === 'string' &&
  import.meta.url === pathToFileURL(process.argv[1]).href;

if (isDirectEntry) {
  main().catch((err) => {
    console.error('[Querytel Sentinel Auth Provision Failed]', sanitizeDatabaseErrorMessage(err));
    process.exit(1);
  });
}
