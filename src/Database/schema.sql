CREATE TABLE IF NOT EXISTS access_tokens (
    id TEXT PRIMARY KEY,
    user_id INTEGER NOT NULL,
    client_id TEXT NOT NULL,
    scopes TEXT NOT NULL,              -- JSON array
    issued_at INTEGER NOT NULL DEFAULT CURRENT_TIMESTAMP,         -- epoch seconds
    expires_at INTEGER NOT NULL         -- epoch seconds
);

CREATE INDEX IF NOT EXISTS idx_access_tokens_user
    ON access_tokens(user_id);

CREATE INDEX IF NOT EXISTS idx_access_tokens_client
    ON access_tokens(client_id);

CREATE INDEX IF NOT EXISTS idx_access_tokens_exp
    ON access_tokens(expires_at);

CREATE TABLE IF NOT EXISTS refresh_tokens (
  id TEXT PRIMARY KEY,
  access_token_id TEXT NOT NULL,
  expires_at TEXT NOT NULL,
  revoked INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS auth_codes (
    id TEXT PRIMARY KEY,
    user_id INTEGER NOT NULL,
    client_id TEXT NOT NULL,
    scopes TEXT NOT NULL,               -- JSON array
    issued_at INTEGER NOT NULL DEFAULT CURRENT_TIMESTAMP,
    expires_at INTEGER NOT NULL,
    redirect_uri TEXT NOT NULL,
    code_challenge TEXT NULL,
    code_challenge_method TEXT NULL
);

CREATE INDEX IF NOT EXISTS idx_auth_codes_exp
    ON auth_codes(expires_at);

CREATE INDEX IF NOT EXISTS idx_auth_codes_client
    ON auth_codes(client_id);

CREATE TABLE IF NOT EXISTS oidc_rate_limit (
    key TEXT PRIMARY KEY,
    attempts INTEGER NOT NULL,
    first_attempt INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_rate_limit_first_attempt
    ON oidc_rate_limit(first_attempt);
