-- Querytel Sentinel — Stage 7.5A Authentication Foundation Schema
-- Version: 0005_stage_7_5_auth_foundation
--
-- Additive migration introducing server-side credential and opaque session
-- storage linked to the existing `analysts` table.
--
-- Design invariants:
--   - Zero changes to existing tables, constraints, triggers, or seeded demo rows.
--   - `auth_credentials` stores ONLY versioned scrypt password hashes (never plaintext).
--   - `auth_sessions` stores ONLY SHA-256 hashes of opaque 256-bit tokens (never raw tokens).
--   - Soft revocation (`revoked_at`) avoids requiring DELETE grants for `querytel_app`.
--   - Referential integrity enforced with ON DELETE RESTRICT against `analysts(id)`.

CREATE TABLE IF NOT EXISTS auth_credentials (
  analyst_id TEXT PRIMARY KEY
    CONSTRAINT fk_auth_credentials_analyst
    REFERENCES analysts (id)
    ON DELETE RESTRICT,
  email_normalized TEXT NOT NULL,
  password_hash TEXT NOT NULL,
  is_active BOOLEAN NOT NULL DEFAULT TRUE,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  CONSTRAINT uq_auth_credentials_email_normalized UNIQUE (email_normalized),
  CONSTRAINT chk_auth_credentials_email_normalized CHECK (
    email_normalized = LOWER(BTRIM(email_normalized))
    AND length(email_normalized) >= 3
    AND length(email_normalized) <= 254
    AND email_normalized LIKE '%@%'
  ),
  CONSTRAINT chk_auth_credentials_password_hash_versioned CHECK (
    password_hash LIKE 'scrypt$v%'
    AND length(password_hash) >= 64
    AND length(password_hash) <= 512
  )
);

CREATE INDEX IF NOT EXISTS idx_auth_credentials_active_email
  ON auth_credentials (email_normalized)
  WHERE is_active = TRUE;

CREATE TABLE IF NOT EXISTS auth_sessions (
  token_hash TEXT PRIMARY KEY,
  analyst_id TEXT NOT NULL
    CONSTRAINT fk_auth_sessions_analyst
    REFERENCES analysts (id)
    ON DELETE RESTRICT,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  expires_at TIMESTAMPTZ NOT NULL,
  last_seen_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  revoked_at TIMESTAMPTZ,
  user_agent_summary TEXT,
  CONSTRAINT chk_auth_sessions_token_hash_sha256 CHECK (
    token_hash ~ '^[a-f0-9]{64}$'
  ),
  CONSTRAINT chk_auth_sessions_expiry_after_create CHECK (
    expires_at > created_at
  ),
  CONSTRAINT chk_auth_sessions_user_agent_length CHECK (
    user_agent_summary IS NULL OR length(user_agent_summary) <= 200
  )
);

CREATE INDEX IF NOT EXISTS idx_auth_sessions_analyst_active
  ON auth_sessions (analyst_id, expires_at DESC)
  WHERE revoked_at IS NULL;

CREATE INDEX IF NOT EXISTS idx_auth_sessions_expires_at
  ON auth_sessions (expires_at);
