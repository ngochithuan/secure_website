'use strict';
/**
 * Append-only, hash-chained security audit log.
 *
 * Each entry stores SHA-256(prev_hash || canonical entry). Rewriting or
 * deleting an entry breaks the chain, which verifyChain() detects. At the
 * database level the application account only has INSERT/SELECT on the
 * table, and triggers block UPDATE/DELETE/TRUNCATE for everyone.
 *
 * Passwords, session tokens and database credentials are NEVER logged:
 * logEvent() drops every detail key that looks sensitive.
 */
const crypto = require('crypto');

const GENESIS = '0'.repeat(64);
const SENSITIVE = ['password', 'passwd', 'pw', 'token', 'secret', 'csrf', 'cookie', 'session'];
const CHAIN_LOCK = 4242; // pg advisory lock id serialising chain appends
// Timestamp as text with microseconds in UTC (JS Date only keeps ms).
const TS_SQL = `to_char(%s AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"')`;

function clean(details) {
  const out = {};
  for (const [k, v] of Object.entries(details || {})) {
    if (SENSITIVE.some((s) => k.toLowerCase().includes(s))) continue;
    out[k] = v === null || v === undefined || typeof v === 'number' || typeof v === 'boolean'
      ? (v === undefined ? null : v)
      : String(v).slice(0, 200);
  }
  return out;
}

/** JSON with recursively sorted keys, so the hash input is deterministic. */
function canonical(value) {
  if (Array.isArray(value)) return `[${value.map(canonical).join(',')}]`;
  if (value && typeof value === 'object') {
    return `{${Object.keys(value).sort().map((k) => `${JSON.stringify(k)}:${canonical(value[k])}`).join(',')}}`;
  }
  return JSON.stringify(value === undefined ? null : value);
}

function digest(prev, ts, actorId, actor, event, target, result, details, ip) {
  const input = canonical([prev, ts, actorId, actor, event, target, result, details, ip]);
  return crypto.createHash('sha256').update(input).digest('hex');
}

function clientIp(req) {
  return req && req.ip ? req.ip.replace(/^::ffff:/, '') : null;
}

/**
 * Insert an audit record into the CURRENT transaction of req.db.
 * Success events are committed together with the change they describe
 * (atomic). Denials use logAndCommit(), which commits the record alone.
 */
async function logEvent(req, eventType, result, target = null, details = {}, actor) {
  const user = actor !== undefined ? actor : req.user;
  const actorId = user ? user.id : null;
  const actorName = user ? user.username : null;
  const d = clean(details);
  const ip = clientIp(req);
  const db = req.db;

  await db.query('SELECT pg_advisory_xact_lock($1)', [CHAIN_LOCK]);
  const last = await db.one('SELECT entry_hash FROM audit_log ORDER BY id DESC LIMIT 1');
  const prev = last ? last.entry_hash : GENESIS;
  const { ts } = await db.one(`SELECT ${TS_SQL.replace('%s', 'clock_timestamp()')} AS ts`);
  const entryHash = digest(prev, ts, actorId, actorName, eventType, target, result, d, ip);
  await db.query(
    `INSERT INTO audit_log (ts, actor_user_id, actor_username, event_type, target,
                            result, details, source_ip, prev_hash, entry_hash)
     VALUES ($1::timestamptz, $2, $3, $4, $5, $6, $7::jsonb, $8, $9, $10)`,
    [ts, actorId, actorName, eventType, target, result, JSON.stringify(d), ip, prev, entryHash],
  );
}

/** Discard pending work, write the audit record and commit it. */
async function logAndCommit(req, eventType, result, target, details, actor) {
  await req.db.rollback();
  await logEvent(req, eventType, result, target, details, actor);
  await req.db.commit();
}

/** Returns { ok, checked, firstBad }. */
async function verifyChain(db) {
  const rows = await db.query(
    `SELECT id, ${TS_SQL.replace('%s', 'ts')} AS ts_text, actor_user_id, actor_username,
            event_type, target, result, details, source_ip, prev_hash, entry_hash
       FROM audit_log ORDER BY id`);
  let prev = GENESIS;
  for (const r of rows) {
    if (r.prev_hash !== prev) return { ok: false, checked: rows.length, firstBad: r.id };
    const h = digest(prev, r.ts_text, r.actor_user_id, r.actor_username, r.event_type,
      r.target, r.result, r.details, r.source_ip);
    if (h !== r.entry_hash) return { ok: false, checked: rows.length, firstBad: r.id };
    prev = r.entry_hash;
  }
  return { ok: true, checked: rows.length, firstBad: null };
}

module.exports = { logEvent, logAndCommit, verifyChain, GENESIS };
