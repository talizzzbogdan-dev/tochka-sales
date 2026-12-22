-- Additive migration. Existing users, sessions, grants and materials are unchanged.
CREATE TABLE IF NOT EXISTS clerk_identities (
  clerk_user_id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL UNIQUE REFERENCES users(id) ON DELETE CASCADE,
  linked_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS clerk_sessions (
  token_hash TEXT PRIMARY KEY REFERENCES sessions(token_hash) ON DELETE CASCADE,
  clerk_session_id TEXT NOT NULL,
  clerk_user_id TEXT NOT NULL REFERENCES clerk_identities(clerk_user_id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS clerk_sessions_provider ON clerk_sessions(clerk_session_id);
