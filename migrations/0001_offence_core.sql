-- Crusader Offence Core Operational Schema (Cloudflare D1 Free Tier - R$ 0)
-- Eliminates KV RMW lost updates on Kill Switch, duplicate LAN probe jobs,
-- non-atomic TOTP replay, 288 KV writes/day per Red Probe, and 30d report expiry.

CREATE TABLE IF NOT EXISTS offence_engagements (
  engagement_id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  kill_switch_active INTEGER NOT NULL DEFAULT 0,
  starts_at TEXT NOT NULL,
  expires_at TEXT NOT NULL,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  data_json TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_offence_eng_created ON offence_engagements(created_at DESC);

CREATE TABLE IF NOT EXISTS offence_probes (
  probe_id TEXT PRIMARY KEY,
  hostname TEXT NOT NULL,
  last_seen_at TEXT NOT NULL,
  data_json TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_offence_probes_seen ON offence_probes(last_seen_at DESC);

CREATE TABLE IF NOT EXISTS offence_probe_control (
  id INTEGER PRIMARY KEY CHECK (id = 1),
  enabled INTEGER NOT NULL DEFAULT 1,
  updated_by TEXT,
  updated_at TEXT
);

CREATE TABLE IF NOT EXISTS offence_probe_jobs (
  job_id TEXT PRIMARY KEY,
  engagement_id TEXT,
  probe_id TEXT NOT NULL,
  target TEXT NOT NULL,
  status TEXT NOT NULL,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  data_json TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_offence_jobs_status ON offence_probe_jobs(status, created_at DESC);

CREATE TABLE IF NOT EXISTS offence_scans (
  scan_id TEXT PRIMARY KEY,
  scan_type TEXT NOT NULL,
  target TEXT NOT NULL,
  tlp TEXT,
  score INTEGER,
  grade TEXT,
  critical_count INTEGER NOT NULL DEFAULT 0,
  high_count INTEGER NOT NULL DEFAULT 0,
  executed_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  summary_json TEXT NOT NULL,
  report_json TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_offence_scans_exec ON offence_scans(executed_at DESC);

CREATE TABLE IF NOT EXISTS offence_replay_nonces (
  fp TEXT PRIMARY KEY,
  expires_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_offence_replay_exp ON offence_replay_nonces(expires_at);

CREATE TABLE IF NOT EXISTS offence_audit_log (
  seq INTEGER PRIMARY KEY AUTOINCREMENT,
  event_type TEXT NOT NULL,
  actor_id TEXT NOT NULL,
  prev_hash TEXT NOT NULL,
  entry_hash TEXT NOT NULL,
  payload_json TEXT NOT NULL,
  created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_offence_audit_created ON offence_audit_log(created_at DESC);
