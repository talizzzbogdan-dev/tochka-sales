-- Additive: old users, access grants, and sessions remain intact.
CREATE TABLE IF NOT EXISTS firebase_identities (
  firebase_uid TEXT PRIMARY KEY,
  user_id TEXT NOT NULL UNIQUE REFERENCES users(id) ON DELETE CASCADE,
  linked_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS firebase_sessions (
  token_hash TEXT PRIMARY KEY REFERENCES sessions(token_hash) ON DELETE CASCADE,
  firebase_uid TEXT NOT NULL REFERENCES firebase_identities(firebase_uid) ON DELETE CASCADE,
  encrypted_refresh TEXT NOT NULL,
  checked_at INTEGER NOT NULL
);
