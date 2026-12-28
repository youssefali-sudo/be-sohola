-- Migration 0002: account profile and OAuth support
ALTER TABLE users ADD COLUMN phone TEXT;
ALTER TABLE users ADD COLUMN age INTEGER;
ALTER TABLE users ADD COLUMN country TEXT;
ALTER TABLE users ADD COLUMN governorate TEXT;
ALTER TABLE users ADD COLUMN category TEXT;
ALTER TABLE users ADD COLUMN religion TEXT;
ALTER TABLE users ADD COLUMN profile_complete INTEGER NOT NULL DEFAULT 1;
ALTER TABLE users ADD COLUMN oauth_provider TEXT;
CREATE TABLE IF NOT EXISTS oauth_states (
  state_hash TEXT PRIMARY KEY,
  provider TEXT NOT NULL,
  expires_at TEXT NOT NULL,
  created_at TEXT NOT NULL DEFAULT (datetime('now'))
);
