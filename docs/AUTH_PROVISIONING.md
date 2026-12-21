# Querytel Sentinel — Stage 7.5A Authentication Provisioning Guide

This runbook covers applying the Stage 7.5A database migrations and provisioning initial analyst credentials in a controlled deployment environment.

> **Important:** Do **not** run database migrations or account provisioning inside the AI Studio preview shell. That shell does not inherit managed runtime secrets and should never handle production database credentials or analyst passwords.

## 1. Versioned Migrations & SHA-256 Checksums

Apply both additive migrations strictly using the `querytel_migrator` role via `MIGRATION_DATABASE_URL` (direct, non-pooled endpoint):

| Version | File | SHA-256 Checksum |
| --- | --- | --- |
| `0005` | `server/db/migrations/0005_stage_7_5_auth_foundation.sql` | `b2b8a711548816ad5d06e3fee4abd2c9b6ca052178294b18eb465ece4712ba2a` |
| `0006` | `server/db/migrations/0006_stage_7_5_auth_least_privilege_grants.sql` | `e122fe5eb553858864766126174ee66f1a6dbc4e6a35973cbb4557907d2db970` |

### Least-Privilege Summary (`0006`)

- `auth_credentials`: `SELECT` only for `querytel_app` (`INSERT`, `UPDATE`, `DELETE`, `TRUNCATE` explicitly revoked).
- `auth_sessions`: `SELECT`, `INSERT`, `UPDATE` only for `querytel_app` (`DELETE`, `TRUNCATE` explicitly revoked; logout sets `revoked_at`).
- `schema_migrations`: remains restricted from `PUBLIC` and `querytel_app`.
- Existing tables, triggers, constraints, and seeded demo records remain unchanged.

### Running Migrations (Deployment Job or Trusted Operator Shell)

```bash
MIGRATION_DATABASE_URL="postgresql://querytel_migrator:<secret>@<direct-neon-host>/<db>?sslmode=require" \
  npm run db:migrate
```

Verify the output reports versions `0005` and `0006` applied (or skipped if already present with matching checksums).

## 2. Initial Analyst Account Provisioning

Because `querytel_app` has read-only access to `auth_credentials`, credential creation must run via `MIGRATION_DATABASE_URL` (`querytel_migrator`) as a one-off deployment job (for example, a Cloud Run Job or secure operator terminal).

The CLI (`server/db/cliCreateAuthAccount.ts` / `npm run auth:provision`):

- Refuses to accept passwords via command-line flags (`--password`, `-p`, `--pass`, `--pwd`).
- Never prints plaintext passwords, password hashes, or database credentials.
- Requires the target `analyst_id` to already exist in `analysts`.
- Refuses to overwrite an existing credential for the same `analyst_id` or normalized email.
- Stores only a versioned `scrypt` password hash (`scrypt$v1$...`) with a unique random 128-bit salt.
- Enforces password length between 12 and 256 characters.

### Option A — Hidden Interactive TTY Prompt (Recommended for Operators)

```bash
MIGRATION_DATABASE_URL="postgresql://querytel_migrator:<secret>@<direct-neon-host>/<db>?sslmode=require" \
  npm run auth:provision -- \
    --analyst-id analyst-elena-vance \
    --email elena.vance@example.org
```

### Option B — Standard Input Pipe (`--password-stdin`)

```bash
printf '%s' "$INITIAL_ANALYST_PASSWORD" | \
  MIGRATION_DATABASE_URL="postgresql://querytel_migrator:<secret>@<direct-neon-host>/<db>?sslmode=require" \
  npm run auth:provision -- \
    --analyst-id analyst-elena-vance \
    --email elena.vance@example.org \
    --password-stdin
```

### Option C — Environment Variable (Secret Manager Injection for One-Off Jobs)

Inject `MIGRATION_DATABASE_URL` and `SENTINEL_PROVISION_PASSWORD` strictly from your secret manager into a one-off job execution:

```bash
npm run auth:provision -- \
  --analyst-id analyst-elena-vance \
  --email elena.vance@example.org
```

Add `--inactive` if you want to create the account disabled until manual activation.

## 3. Session Cookie & Production Environment Notes

- Session cookies always use `HttpOnly; SameSite=Lax; Path=/` with no `Domain` attribute (host-only).
- When `NODE_ENV=production`, `Secure` is strictly enforced and setting `AUTH_COOKIE_SECURE=false` fails startup.
- Because cookies intentionally remain `SameSite=Lax; Secure`, cross-site embedded preview iframes will not persist authenticated cookies. Direct top-level HTTPS deployments work as intended.
