const schemaReadyDbs = new WeakSet();
const GENESIS_HASH = "0".repeat(64);

export function hasOffenceDb(env) {
  return Boolean(env?.OFFENCE_DB && typeof env.OFFENCE_DB.prepare === "function");
}

async function sha256Hex(input) {
  const buf = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(String(input ?? "")));
  return [...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, "0")).join("");
}

export async function ensureOffenceSchema(db) {
  if (!db || typeof db.prepare !== "function" || schemaReadyDbs.has(db)) return;
  const stmts = [
    `CREATE TABLE IF NOT EXISTS offence_engagements (
      engagement_id TEXT PRIMARY KEY,
      name TEXT NOT NULL,
      kill_switch_active INTEGER NOT NULL DEFAULT 0,
      starts_at TEXT NOT NULL,
      expires_at TEXT NOT NULL,
      created_at TEXT NOT NULL,
      updated_at TEXT NOT NULL,
      data_json TEXT NOT NULL
    )`,
    `CREATE TABLE IF NOT EXISTS offence_probes (
      probe_id TEXT PRIMARY KEY,
      hostname TEXT NOT NULL,
      last_seen_at TEXT NOT NULL,
      data_json TEXT NOT NULL
    )`,
    `CREATE TABLE IF NOT EXISTS offence_probe_control (
      id INTEGER PRIMARY KEY CHECK (id = 1),
      enabled INTEGER NOT NULL DEFAULT 1,
      updated_by TEXT,
      updated_at TEXT
    )`,
    `CREATE TABLE IF NOT EXISTS offence_probe_jobs (
      job_id TEXT PRIMARY KEY,
      engagement_id TEXT,
      probe_id TEXT NOT NULL,
      target TEXT NOT NULL,
      status TEXT NOT NULL,
      created_at TEXT NOT NULL,
      updated_at TEXT NOT NULL,
      data_json TEXT NOT NULL
    )`,
    `CREATE TABLE IF NOT EXISTS offence_scans (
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
    )`,
    `CREATE TABLE IF NOT EXISTS offence_replay_nonces (
      fp TEXT PRIMARY KEY,
      expires_at INTEGER NOT NULL
    )`,
    `CREATE TABLE IF NOT EXISTS offence_audit_log (
      seq INTEGER PRIMARY KEY AUTOINCREMENT,
      event_type TEXT NOT NULL,
      actor_id TEXT NOT NULL,
      prev_hash TEXT NOT NULL,
      entry_hash TEXT NOT NULL,
      payload_json TEXT NOT NULL,
      created_at TEXT NOT NULL
    )`,
  ];
  for (const sql of stmts) {
    await db.prepare(sql).run();
  }
  schemaReadyDbs.add(db);
}

/**
 * Atomic single-use replay nonce claim in D1 (zero cross-PoP race, zero KV write quota).
 * Returns true if freshly claimed, false if already active (replay detected).
 */
export async function claimOffenceReplayNonce(db, fp, nowSec, ttlSec) {
  await ensureOffenceSchema(db);
  const expiresAt = nowSec + ttlSec;
  const ins = await db
    .prepare("INSERT OR IGNORE INTO offence_replay_nonces (fp, expires_at) VALUES (?, ?)")
    .bind(fp, expiresAt)
    .run();
  if (Number(ins?.meta?.changes ?? 0) > 0) {
    return true;
  }
  const reclaimed = await db
    .prepare("UPDATE offence_replay_nonces SET expires_at = ? WHERE fp = ? AND expires_at <= ?")
    .bind(expiresAt, fp, nowSec)
    .run();
  return Number(reclaimed?.meta?.changes ?? 0) > 0;
}

/**
 * Append-only SHA-256 hash-chained audit trail for Red Team governance events (RoE, Kill Switch, GRC).
 */
export async function appendOffenceAudit(env, { event_type, actor_id, payload = {} }) {
  if (!hasOffenceDb(env)) return null;
  const db = env.OFFENCE_DB;
  try {
    await ensureOffenceSchema(db);
    const createdAt = new Date().toISOString();
    const payloadJson = JSON.stringify(payload ?? {});
    const last = await db
      .prepare("SELECT entry_hash FROM offence_audit_log ORDER BY seq DESC LIMIT 1")
      .first();
    const prevHash = last?.entry_hash || GENESIS_HASH;
    const entryHash = await sha256Hex(`offence.worm.v1|${prevHash}|${event_type}|${actor_id}|${createdAt}|${payloadJson}`);
    await db
      .prepare(
        `INSERT INTO offence_audit_log (event_type, actor_id, prev_hash, entry_hash, payload_json, created_at)
         VALUES (?, ?, ?, ?, ?, ?)`
      )
      .bind(String(event_type), String(actor_id || "red_team"), prevHash, entryHash, payloadJson, createdAt)
      .run();
    return { prev_hash: prevHash, entry_hash: entryHash, created_at: createdAt };
  } catch {
    return null;
  }
}
