-- Querytel Sentinel — Stage 7.3.1 Least-Privilege Runtime Permissions
-- Version: 0002_stage_7_3_1_least_privilege_grants
--
-- Executed exclusively by the migration role (`querytel_migrator`) via
-- MIGRATION_DATABASE_URL. Grants the runtime application role (`querytel_app`)
-- ONLY the minimal privileges required by actual Stage 7.3 repositories and
-- idempotent baseline seeding (`server/db/seed.ts`):
--
--   - `schema_migrations`: restricted to `querytel_migrator` (no grants to `querytel_app` or PUBLIC)
--   - `dataset_catalog`:   SELECT, INSERT (used by idempotent baseline seeding; no UPDATE/DELETE/TRUNCATE)
--   - `dataset_imports`:   SELECT, INSERT (used by PostgresDatasetImportRepository; no UPDATE/DELETE/TRUNCATE)
--   - `security_events`:   SELECT, INSERT (used by PostgresSecurityEventRepository + seed; no UPDATE/DELETE/TRUNCATE)
--   - `audit_logs`:        SELECT, INSERT ONLY (strictly append-only; UPDATE, DELETE, TRUNCATE explicitly revoked,
--                          reinforced by BEFORE UPDATE OR DELETE trigger `trg_audit_logs_append_only`)
--   - Sequences (15):      USAGE, SELECT ONLY (enables nextval()/currval() without granting setval()/UPDATE)
--   - Schema `public`:     CREATE is NEVER granted to `querytel_app`
--   - Future Stage 7.4+ objects created by `querytel_migrator` in `public`:
--     default privileges grant SELECT, INSERT, UPDATE on future tables (no DELETE/TRUNCATE)
--     and USAGE, SELECT on future sequences to `querytel_app`. Any future append-only table
--     must explicitly REVOKE UPDATE in its own migration.

DO $$
BEGIN
  -- Restrict migration tracking metadata strictly to the migration owner role.
  REVOKE ALL ON TABLE schema_migrations FROM PUBLIC;

  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'querytel_app') THEN
    REVOKE ALL ON TABLE schema_migrations FROM querytel_app;

    -- Reset and apply exact least-privilege grants on Stage 7.3 application tables.
    REVOKE ALL ON TABLE
      dataset_catalog,
      dataset_imports,
      security_events,
      audit_logs
    FROM PUBLIC, querytel_app;

    GRANT SELECT, INSERT ON TABLE dataset_catalog TO querytel_app;
    GRANT SELECT, INSERT ON TABLE dataset_imports TO querytel_app;
    GRANT SELECT, INSERT ON TABLE security_events TO querytel_app;

    -- Strictly append-only audit trail permissions (defense-in-depth with trg_audit_logs_append_only).
    GRANT SELECT, INSERT ON TABLE audit_logs TO querytel_app;
    REVOKE UPDATE, DELETE, TRUNCATE ON TABLE audit_logs FROM PUBLIC, querytel_app;

    -- Sequences required for BIGSERIAL created_seq and PostgresIdGenerator nextval().
    REVOKE ALL ON SEQUENCE
      security_events_created_seq_seq,
      seq_sentinel_incident,
      seq_sentinel_investigation,
      seq_sentinel_audit,
      seq_sentinel_notification,
      seq_sentinel_note,
      seq_sentinel_task,
      seq_sentinel_timeline,
      seq_sentinel_indicator,
      seq_sentinel_indicator_comment,
      seq_sentinel_indicator_history,
      seq_sentinel_indicator_source,
      seq_sentinel_report,
      seq_sentinel_dataset_import,
      seq_sentinel_sandbox_investigation
    FROM PUBLIC, querytel_app;

    GRANT USAGE, SELECT ON SEQUENCE
      security_events_created_seq_seq,
      seq_sentinel_incident,
      seq_sentinel_investigation,
      seq_sentinel_audit,
      seq_sentinel_notification,
      seq_sentinel_note,
      seq_sentinel_task,
      seq_sentinel_timeline,
      seq_sentinel_indicator,
      seq_sentinel_indicator_comment,
      seq_sentinel_indicator_history,
      seq_sentinel_indicator_source,
      seq_sentinel_report,
      seq_sentinel_dataset_import,
      seq_sentinel_sandbox_investigation
    TO querytel_app;

    -- Default privileges for future tables and sequences created by querytel_migrator in public.
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'querytel_migrator')
       AND pg_has_role(current_user, 'querytel_migrator', 'MEMBER') THEN
      ALTER DEFAULT PRIVILEGES FOR ROLE querytel_migrator IN SCHEMA public
        REVOKE ALL ON TABLES FROM PUBLIC;
      ALTER DEFAULT PRIVILEGES FOR ROLE querytel_migrator IN SCHEMA public
        REVOKE ALL ON SEQUENCES FROM PUBLIC;
      ALTER DEFAULT PRIVILEGES FOR ROLE querytel_migrator IN SCHEMA public
        GRANT SELECT, INSERT, UPDATE ON TABLES TO querytel_app;
      ALTER DEFAULT PRIVILEGES FOR ROLE querytel_migrator IN SCHEMA public
        GRANT USAGE, SELECT ON SEQUENCES TO querytel_app;
    END IF;
  END IF;
END
$$;
