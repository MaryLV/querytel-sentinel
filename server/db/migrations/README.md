# Querytel Sentinel — PostgreSQL Migrations (Stage 7.3 / 7.3.1)

## Versioning & Repeatability

- SQL migrations live in `server/db/migrations/` and follow `<NNNN>_<description>.sql` naming.
- Applied versions and their SHA-256 checksums are recorded in `schema_migrations`.
- Running `npm run db:migrate` is repeatable and safe: already-applied migrations are verified by checksum and skipped; unapplied migrations execute in lexical version order inside a database transaction (`BEGIN` / `COMMIT` / `ROLLBACK`).
- If an already-applied migration file is modified after deployment, the migration runner aborts with a checksum mismatch error rather than silently diverging schema state.

## Role Separation & Environment Variables

- **`MIGRATION_DATABASE_URL`** (direct, non-pooled connection using `querytel_migrator`):
  - Required for `npm run db:migrate` and for optional startup `SENTINEL_AUTO_MIGRATE=true`.
  - Never falls back to `DATABASE_URL`.
  - Owns schema objects (`schema_migrations`, tables, triggers, sequences) and executes `0002_stage_7_3_1_least_privilege_grants.sql`.
- **`DATABASE_URL`** (Neon pooled `-pooler` or direct connection using `querytel_app`):
  - Used exclusively for runtime application queries and `npm run db:seed` (DML-only `INSERT ... ON CONFLICT DO NOTHING`).
  - Has no `CREATE` privilege on `public`, no access to `schema_migrations`, and strictly append-only (`SELECT, INSERT`) access on `audit_logs`.

## Commands

```bash
# Apply pending migrations using MIGRATION_DATABASE_URL (querytel_migrator)
npm run db:migrate

# Run idempotent baseline demo seeding using DATABASE_URL (querytel_app)
npm run db:seed
```

## Safe Rollback & Recovery Policy

- **Never automatically drop production tables or erase existing records.**
- Because `security_events`, `dataset_imports`, and append-only `audit_logs` hold user-imported datasets and compliance audit history, down-migrations are intentionally **not** auto-executed by the application.
- Recommended production recovery procedure:
  1. Take a logical backup (`pg_dump --format=custom`) or Neon branch/point-in-time snapshot before applying a new release migration.
  2. Prefer **forward-fix migrations** (`0003_...sql`) for schema corrections instead of destructive rollbacks.
  3. If an unrecoverable deployment issue occurs immediately after a migration, restore from the pre-migration backup/snapshot into a clean database and cut over application traffic after verification.
  4. In non-production/disposable test environments only, a freshly created test database or dedicated test schema can be dropped externally by the operator.
