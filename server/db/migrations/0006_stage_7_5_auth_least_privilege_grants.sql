-- Querytel Sentinel — Stage 7.5A Least-Privilege Authentication Grants
-- Version: 0006_stage_7_5_auth_least_privilege_grants
--
-- Executed exclusively by the migration role (`querytel_migrator`) via
-- MIGRATION_DATABASE_URL. Enforces strict ownership and minimal runtime
-- privileges for `querytel_app` on Stage 7.5A authentication tables:
--
--   - Ownership:          `auth_credentials`, `auth_sessions` owned by `querytel_migrator`
--   - `schema_migrations`: strictly restricted to `querytel_migrator` (no PUBLIC or `querytel_app`)
--   - `auth_credentials`: SELECT ONLY for `querytel_app`
--                         (INSERT, UPDATE, DELETE, TRUNCATE explicitly revoked;
--                          credential provisioning runs only under `querytel_migrator`.)
--   - `auth_sessions`:    SELECT, INSERT, UPDATE ONLY for `querytel_app`
--                         (DELETE, TRUNCATE explicitly revoked; logout uses `revoked_at`
--                          soft revocation and expiry checks.)
--   - Existing tables, sequences, and default privileges remain preserved.

DO $$
BEGIN
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'querytel_migrator')
     AND pg_has_role(current_user, 'querytel_migrator', 'MEMBER') THEN
    ALTER TABLE auth_credentials OWNER TO querytel_migrator;
    ALTER TABLE auth_sessions OWNER TO querytel_migrator;
  END IF;

  -- Re-affirm restriction on migration tracking metadata and revoke PUBLIC access.
  REVOKE ALL ON TABLE schema_migrations FROM PUBLIC;
  REVOKE ALL ON TABLE auth_credentials, auth_sessions FROM PUBLIC;

  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'querytel_app') THEN
    REVOKE ALL ON TABLE schema_migrations FROM querytel_app;

    -- Reset grants on new tables to override default privileges (which include INSERT/UPDATE).
    REVOKE ALL ON TABLE auth_credentials, auth_sessions FROM querytel_app;

    -- Runtime authentication verifies credentials read-only; provisioning requires querytel_migrator.
    GRANT SELECT ON TABLE auth_credentials TO querytel_app;
    REVOKE INSERT, UPDATE, DELETE, TRUNCATE ON TABLE auth_credentials FROM PUBLIC, querytel_app;

    -- Runtime sessions support creation, lookup, last_seen_at refresh, and soft revocation (revoked_at).
    GRANT SELECT, INSERT, UPDATE ON TABLE auth_sessions TO querytel_app;
    REVOKE DELETE, TRUNCATE ON TABLE auth_sessions FROM PUBLIC, querytel_app;

    -- Preserve default privileges for future objects created by querytel_migrator.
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
