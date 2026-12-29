PRAGMA journal_mode = WAL;
PRAGMA synchronous = FULL;
PRAGMA foreign_keys = ON;
CREATE TABLE job (
  id INTEGER PRIMARY KEY CHECK (id=1),
  revision INTEGER NOT NULL,
  state TEXT NOT NULL,
  view TEXT
) STRICT;
CREATE TABLE events (
  revision INTEGER PRIMARY KEY,
  observation TEXT NOT NULL,
  decision TEXT NOT NULL
) STRICT;
CREATE TABLE proofs (
  step INTEGER PRIMARY KEY CHECK(step>0),
  revision INTEGER NOT NULL REFERENCES events
) STRICT;
CREATE TABLE simulated_receipts (
  job_id INTEGER PRIMARY KEY REFERENCES job,
  step INTEGER NOT NULL REFERENCES proofs,
  revision INTEGER NOT NULL REFERENCES events
) STRICT;
CREATE TABLE pending_actions (
  revision INTEGER NOT NULL REFERENCES events,
  slot INTEGER NOT NULL,
  action TEXT NOT NULL,
  call_id TEXT NOT NULL UNIQUE,
  status TEXT NOT NULL CHECK(status IN ('ready','intent','observed','obsolete')),
  PRIMARY KEY(revision,slot)
) STRICT;
