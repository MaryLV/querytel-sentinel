import crypto from 'node:crypto';

/**
 * Versioned password hashing using Node.js built-in `crypto.scrypt`,
 * per-password random salts, and constant-time digest comparison.
 *
 * Stored format (PHC-style, self-describing for future upgrades):
 *   scrypt$v1$N=<cost>$r=<blockSize>$p=<parallelization>$dkLen=<bytes>$<saltHex>$<hashHex>
 *
 * Current defaults (OWASP-aligned interactive login profile):
 *   - N = 16384 (2^14)
 *   - r = 8
 *   - p = 1
 *   - dkLen = 64 bytes (512-bit derived key)
 *   - salt = 16 bytes (128-bit random salt per password)
 *   - maxmem = 64 MiB (headroom above 128 * N * r = 16 MiB)
 */
export interface ScryptParams {
  version: 'v1';
  N: number;
  r: number;
  p: number;
  dkLen: number;
  saltBytes: number;
  maxmem: number;
}

export const DEFAULT_SCRYPT_PARAMS: Readonly<ScryptParams> = Object.freeze({
  version: 'v1',
  N: 16384,
  r: 8,
  p: 1,
  dkLen: 64,
  saltBytes: 16,
  maxmem: 64 * 1024 * 1024,
});

export const MIN_PASSWORD_LENGTH = 12;
export const MAX_PASSWORD_LENGTH = 256;

const HASH_PATTERN =
  /^scrypt\$(v\d+)\$N=(\d+)\$r=(\d+)\$p=(\d+)\$dkLen=(\d+)\$([a-f0-9]+)\$([a-f0-9]+)$/;

// Pre-computed dummy scrypt hash used to equalize timing when email lookup misses
// or an account is inactive. Never matches any real password.
let cachedDummyHash: string | null = null;

function isPowerOfTwo(value: number): boolean {
  return Number.isInteger(value) && value >= 1024 && (value & (value - 1)) === 0;
}

function deriveScryptKey(
  password: string,
  salt: Buffer,
  params: Pick<ScryptParams, 'N' | 'r' | 'p' | 'dkLen' | 'maxmem'>,
): Promise<Buffer> {
  return new Promise((resolve, reject) => {
    crypto.scrypt(
      password,
      salt,
      params.dkLen,
      {
        N: params.N,
        r: params.r,
        p: params.p,
        maxmem: params.maxmem,
      },
      (err, derivedKey) => {
        if (err) {
          reject(err);
          return;
        }
        resolve(derivedKey);
      },
    );
  });
}

export function normalizeEmail(rawEmail: string): string {
  return rawEmail.trim().toLowerCase();
}

export function validateEmailFormat(email: string): boolean {
  const normalized = normalizeEmail(email);
  if (normalized.length < 3 || normalized.length > 254) {
    return false;
  }
  return /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(normalized);
}

/**
 * Enforces password length policy for credential provisioning.
 * Does NOT echo the password in any error message.
 */
export function validatePasswordForProvisioning(password: string): string | null {
  if (typeof password !== 'string') {
    return 'Password must be a string.';
  }
  if (password.length < MIN_PASSWORD_LENGTH) {
    return `Password must be at least ${MIN_PASSWORD_LENGTH} characters long.`;
  }
  if (password.length > MAX_PASSWORD_LENGTH) {
    return `Password must not exceed ${MAX_PASSWORD_LENGTH} characters.`;
  }
  return null;
}

export interface ParsedPasswordHash {
  version: string;
  N: number;
  r: number;
  p: number;
  dkLen: number;
  salt: Buffer;
  hash: Buffer;
}

export function parsePasswordHash(storedHash: string): ParsedPasswordHash | null {
  if (typeof storedHash !== 'string' || storedHash.length > 512) {
    return null;
  }
  const match = HASH_PATTERN.exec(storedHash);
  if (!match) {
    return null;
  }
  const version = match[1];
  if (version !== 'v1') {
    return null;
  }
  const N = Number.parseInt(match[2], 10);
  const r = Number.parseInt(match[3], 10);
  const p = Number.parseInt(match[4], 10);
  const dkLen = Number.parseInt(match[5], 10);
  const saltHex = match[6];
  const hashHex = match[7];

  // Bound parsed parameters to prevent CPU/memory DoS from tampered records.
  if (
    !isPowerOfTwo(N) ||
    N > 131072 ||
    !Number.isInteger(r) ||
    r < 1 ||
    r > 32 ||
    !Number.isInteger(p) ||
    p < 1 ||
    p > 8 ||
    !Number.isInteger(dkLen) ||
    dkLen < 16 ||
    dkLen > 128
  ) {
    return null;
  }

  // Ensure even hex lengths and minimum salt/key byte sizes.
  if (
    saltHex.length % 2 !== 0 ||
    saltHex.length < 32 ||
    hashHex.length !== dkLen * 2
  ) {
    return null;
  }

  return {
    version,
    N,
    r,
    p,
    dkLen,
    salt: Buffer.from(saltHex, 'hex'),
    hash: Buffer.from(hashHex, 'hex'),
  };
}

export async function hashPassword(
  password: string,
  params: ScryptParams = DEFAULT_SCRYPT_PARAMS,
): Promise<string> {
  const policyError = validatePasswordForProvisioning(password);
  if (policyError) {
    throw new Error(policyError);
  }
  const salt = crypto.randomBytes(params.saltBytes);
  const derivedKey = await deriveScryptKey(password, salt, params);
  return `scrypt$${params.version}$N=${params.N}$r=${params.r}$p=${params.p}$dkLen=${params.dkLen}$${salt.toString('hex')}$${derivedKey.toString('hex')}`;
}

export async function verifyPassword(password: string, storedHash: string): Promise<boolean> {
  if (typeof password !== 'string' || password.length === 0 || password.length > MAX_PASSWORD_LENGTH) {
    return false;
  }
  const parsed = parsePasswordHash(storedHash);
  if (!parsed) {
    return false;
  }

  const requiredMem = 128 * parsed.N * parsed.r;
  const maxmem = Math.max(DEFAULT_SCRYPT_PARAMS.maxmem, requiredMem * 2);
  if (maxmem > 256 * 1024 * 1024) {
    return false;
  }

  const candidateKey = await deriveScryptKey(password, parsed.salt, {
    N: parsed.N,
    r: parsed.r,
    p: parsed.p,
    dkLen: parsed.dkLen,
    maxmem,
  });

  if (candidateKey.length !== parsed.hash.length) {
    return false;
  }
  return crypto.timingSafeEqual(candidateKey, parsed.hash);
}

/**
 * Performs a constant-cost scrypt verification against a random dummy hash when
 * an email is not found or an account is inactive, reducing timing side channels.
 */
export async function verifyDummyPassword(password: string): Promise<void> {
  if (!cachedDummyHash) {
    cachedDummyHash = await hashPassword(crypto.randomBytes(24).toString('hex'));
  }
  const boundedPassword =
    typeof password === 'string' && password.length > 0 && password.length <= MAX_PASSWORD_LENGTH
      ? password
      : 'invalid-login-attempt';
  await verifyPassword(boundedPassword, cachedDummyHash);
}

/**
 * Indicates whether a verified password hash uses older parameters than
 * the active defaults and should be upgraded on a future maintenance pass.
 */
export function passwordHashNeedsRehash(
  storedHash: string,
  targetParams: ScryptParams = DEFAULT_SCRYPT_PARAMS,
): boolean {
  const parsed = parsePasswordHash(storedHash);
  if (!parsed) {
    return true;
  }
  return (
    parsed.version !== targetParams.version ||
    parsed.N !== targetParams.N ||
    parsed.r !== targetParams.r ||
    parsed.p !== targetParams.p ||
    parsed.dkLen !== targetParams.dkLen
  );
}
