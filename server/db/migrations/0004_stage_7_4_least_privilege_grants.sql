-- Querytel Sentinel — Stage 7.4A Least-Privilege Runtime Permissions
-- Version: 0004_stage_7_4_least_privilege_grants
--
-- Executed exclusively by the migration role (`querytel_migrator`) via
-- MIGRATION_DATABASE_URL. Enforces strict ownership and minimal runtime
-- privileges for `querytel_app` across all 18 Stage 7.4 tables and 4 new
-- BIGSERIAL ordering sequences:
--
--   - Ownership:          all 18 new tables (and owned sequences) owned by `querytel_migrator`
--   - `schema_migrations`: strictly restricted to `querytel_migrator` (no PUBLIC or `querytel_app`)
--   - Read-only / strictly append-only Stage 7.4 tables (9):
--       analysts, risk_assessments, sandbox_scans, report_history,
--       investigation_notes, investigation_timeline_entries,
--       indicator_source_evidence, indicator_comments, indicator_history
--       -> SELECT, INSERT ONLY for `querytel_app`; UPDATE, DELETE, TRUNCATE explicitly revoked
--   - Mutable operational Stage 7.4 tables (9):
--       detection_rule_configs, detection_alert_overrides, notifications,
--       incidents, investigations, investigation_tasks,
--       investigation_workflow_steps, threat_indicators, sandbox_investigations
--       -> SELECT, INSERT, UPDATE ONLY for `querytel_app`; DELETE, TRUNCATE explicitly revoked
--   - New BIGSERIAL sequences (4):
--       incidents_created_seq_seq, notifications_created_seq_seq,
--       investigation_timeline_entries_created_seq_seq, indicator_history_created_seq_seq
--       -> USAGE, SELECT ONLY for `querytel_app` (never UPDATE / setval)
--   - Schema `public`:    CREATE is NEVER granted to `querytel_app`
--   - Stage 7.3 tables, sequences, and default privileges remain preserved.

DO $$
BEGIN
  -- Ensure all Stage 7.4 tables (and their owned BIGSERIAL sequences) are owned by querytel_migrator.
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'querytel_migrator')
     AND pg_has_role(current_user, 'querytel_migrator', 'MEMBER') THEN
    ALTER TABLE analysts OWNER TO querytel_migrator;
    ALTER TABLE risk_assessments OWNER TO querytel_migrator;
    ALTER TABLE incidents OWNER TO querytel_migrator;
    ALTER TABLE notifications OWNER TO querytel_migrator;
    ALTER TABLE report_history OWNER TO querytel_migrator;
    ALTER TABLE detection_rule_configs OWNER TO querytel_migrator;
    ALTER TABLE detection_alert_overrides OWNER TO querytel_migrator;
    ALTER TABLE investigations OWNER TO querytel_migrator;
    ALTER TABLE investigation_notes OWNER TO querytel_migrator;
    ALTER TABLE investigation_tasks OWNER TO querytel_migrator;
    ALTER TABLE investigation_timeline_entries OWNER TO querytel_migrator;
    ALTER TABLE investigation_workflow_steps OWNER TO querytel_migrator;
    ALTER TABLE threat_indicators OWNER TO querytel_migrator;
    ALTER TABLE indicator_source_evidence OWNER TO querytel_migrator;
    ALTER TABLE indicator_comments OWNER TO querytel_migrator;
    ALTER TABLE indicator_history OWNER TO querytel_migrator;
    ALTER TABLE sandbox_scans OWNER TO querytel_migrator;
    ALTER TABLE sandbox_investigations OWNER TO querytel_migrator;
  END IF;

  -- Re-affirm restriction on migration tracking metadata and revoke PUBLIC access on all new objects.
  REVOKE ALL ON TABLE schema_migrations FROM PUBLIC;

  REVOKE ALL ON TABLE
    analysts,
    risk_assessments,
    sandbox_scans,
    report_history,
    investigation_notes,
    investigation_timeline_entries,
    indicator_source_evidence,
    indicator_comments,
    indicator_history,
    detection_rule_configs,
    detection_alert_overrides,
    notifications,
    incidents,
    investigations,
    investigation_tasks,
    investigation_workflow_steps,
    threat_indicators,
    sandbox_investigations
  FROM PUBLIC;

  REVOKE ALL ON SEQUENCE
    incidents_created_seq_seq,
    notifications_created_seq_seq,
    investigation_timeline_entries_created_seq_seq,
    indicator_history_created_seq_seq
  FROM PUBLIC;

  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'querytel_app') THEN
    REVOKE ALL ON TABLE schema_migrations FROM querytel_app;

    -- Reset all Stage 7.4 table grants for querytel_app (overrides Stage 7.3 default UPDATE grant).
    REVOKE ALL ON TABLE
      analysts,
      risk_assessments,
      sandbox_scans,
      report_history,
      investigation_notes,
      investigation_timeline_entries,
      indicator_source_evidence,
      indicator_comments,
      indicator_history,
      detection_rule_configs,
      detection_alert_overrides,
      notifications,
      incidents,
      investigations,
      investigation_tasks,
      investigation_workflow_steps,
      threat_indicators,
      sandbox_investigations
    FROM querytel_app;

    -- Read-only (seeded lookup) and strictly append-only tables: SELECT, INSERT ONLY.
    GRANT SELECT, INSERT ON TABLE analysts TO querytel_app;
    GRANT SELECT, INSERT ON TABLE risk_assessments TO querytel_app;
    GRANT SELECT, INSERT ON TABLE sandbox_scans TO querytel_app;
    GRANT SELECT, INSERT ON TABLE report_history TO querytel_app;
    GRANT SELECT, INSERT ON TABLE investigation_notes TO querytel_app;
    GRANT SELECT, INSERT ON TABLE investigation_timeline_entries TO querytel_app;
    GRANT SELECT, INSERT ON TABLE indicator_source_evidence TO querytel_app;
    GRANT SELECT, INSERT ON TABLE indicator_comments TO querytel_app;
    GRANT SELECT, INSERT ON TABLE indicator_history TO querytel_app;

    REVOKE UPDATE, DELETE, TRUNCATE ON TABLE
      analysts,
      risk_assessments,
      sandbox_scans,
      report_history,
      investigation_notes,
      investigation_timeline_entries,
      indicator_source_evidence,
      indicator_comments,
      indicator_history
    FROM PUBLIC, querytel_app;

    -- Mutable operational tables: SELECT, INSERT, UPDATE ONLY (no DELETE or TRUNCATE).
    GRANT SELECT, INSERT, UPDATE ON TABLE detection_rule_configs TO querytel_app;
    GRANT SELECT, INSERT, UPDATE ON TABLE detection_alert_overrides TO querytel_app;
    GRANT SELECT, INSERT, UPDATE ON TABLE notifications TO querytel_app;
    GRANT SELECT, INSERT, UPDATE ON TABLE incidents TO querytel_app;
    GRANT SELECT, INSERT, UPDATE ON TABLE investigations TO querytel_app;
    GRANT SELECT, INSERT, UPDATE ON TABLE investigation_tasks TO querytel_app;
    GRANT SELECT, INSERT, UPDATE ON TABLE investigation_workflow_steps TO querytel_app;
    GRANT SELECT, INSERT, UPDATE ON TABLE threat_indicators TO querytel_app;
    GRANT SELECT, INSERT, UPDATE ON TABLE sandbox_investigations TO querytel_app;

    REVOKE DELETE, TRUNCATE ON TABLE
      detection_rule_configs,
      detection_alert_overrides,
      notifications,
      incidents,
      investigations,
      investigation_tasks,
      investigation_workflow_steps,
      threat_indicators,
      sandbox_investigations
    FROM PUBLIC, querytel_app;

    -- New BIGSERIAL sequences: USAGE, SELECT ONLY (never UPDATE / setval).
    REVOKE ALL ON SEQUENCE
      incidents_created_seq_seq,
      notifications_created_seq_seq,
      investigation_timeline_entries_created_seq_seq,
      indicator_history_created_seq_seq
    FROM querytel_app;

    GRANT USAGE, SELECT ON SEQUENCE
      incidents_created_seq_seq,
      notifications_created_seq_seq,
      investigation_timeline_entries_created_seq_seq,
      indicator_history_created_seq_seq
    TO querytel_app;

    -- Preserve Stage 7.3 default privileges for future objects created by querytel_migrator.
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
