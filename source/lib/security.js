'use strict';
/** Authentication primitives: password hashing, server-side sessions, CSRF. */
const crypto = require('crypto');
const argon2 = require('argon2');

const SESSION_COOKIE = 'uni_session';
const PRELOGIN_COOKIE = 'uni_prelogin';
const IDLE_TIMEOUT = '30 minutes';
const ABSOLUTE_TIMEOUT_MS = 8 * 60 * 60 * 1000;
const MAX_FAILED_LOGINS = 5;
const LOCKOUT = '15 minutes';

// Argon2id with RFC 9106 "second recommended" parameters (64 MiB, t=3, p=4).
const ARGON2_OPTS = { type: argon2.argon2id, memoryCost: 65536, timeCost: 3, parallelism: 4 };

// Hash used when the username does not exist, so a failed login takes the
// same time either way and does not reveal valid usernames.
let dummyHash = null;
async function getDummyHash() {
  if (!dummyHash) dummyHash = await argon2.hash(crypto.randomBytes(16).toString('hex'), ARGON2_OPTS);
  return dummyHash;
}

// ----------------------------------------------------------------- passwords
async function hashPassword(password) {
  return argon2.hash(password, ARGON2_OPTS);
}

async function verifyPassword(storedHash, password) {
  try {
    const ok = await argon2.verify(storedHash || (await getDummyHash()), password);
    return ok && Boolean(storedHash);
  } catch {
    return false;
  }
}

// ------------------------------------------------------------------ sessions
const sha256 = (s) => crypto.createHash('sha256').update(s).digest('hex');

/**
 * Create a fresh session: a new random token on every login prevents
 * session fixation. Returns the raw token for the cookie; only its SHA-256
 * is stored server-side.
 */
async function createSession(db, userId) {
  const token = crypto.randomBytes(32).toString('base64url');
  await db.query(
    `INSERT INTO sessions (token_hash, user_id, csrf_token, expires_at)
     VALUES ($1, $2, $3, now() + $4::interval)`,
    [sha256(token), userId, crypto.randomBytes(32).toString('hex'), `${ABSOLUTE_TIMEOUT_MS / 1000} seconds`],
  );
  return token;
}

/**
 * Resolve the session cookie. Revoked, expired or idle sessions and
 * disabled users are rejected. Returns { session, user } or null.
 */
async function loadSession(req) {
  const token = req.cookies[SESSION_COOKIE];
  if (typeof token !== 'string' || !token || token.length > 128) return null;
  const row = await req.db.one(
    `SELECT s.token_hash, s.csrf_token, s.user_id, u.username, u.full_name
       FROM sessions s JOIN users u ON u.id = s.user_id
      WHERE s.token_hash = $1
        AND s.revoked_at IS NULL
        AND s.expires_at > now()
        AND s.last_seen_at > now() - $2::interval
        AND u.is_active`,
    [sha256(token), IDLE_TIMEOUT]);
  if (!row) {
    await req.db.rollback();
    return null;
  }
  await req.db.query('UPDATE sessions SET last_seen_at = now() WHERE token_hash = $1', [row.token_hash]);
  await req.db.commit();
  return {
    session: { tokenHash: row.token_hash, csrfToken: row.csrf_token },
    user: { id: row.user_id, username: row.username, full_name: row.full_name },
  };
}

async function revokeSession(db, tokenHash) {
  await db.query('UPDATE sessions SET revoked_at = now() WHERE token_hash = $1 AND revoked_at IS NULL', [tokenHash]);
}

async function revokeAllSessions(db, userId) {
  await db.query('UPDATE sessions SET revoked_at = now() WHERE user_id = $1 AND revoked_at IS NULL', [userId]);
}

function cookieOptions(cfg, maxAge) {
  const o = { httpOnly: true, sameSite: 'strict', secure: cfg.SESSION_COOKIE_SECURE, path: '/' };
  if (maxAge) o.maxAge = maxAge;
  return o;
}

function setSessionCookie(res, cfg, token) {
  res.cookie(SESSION_COOKIE, token, cookieOptions(cfg, ABSOLUTE_TIMEOUT_MS));
}

function clearSessionCookie(res, cfg) {
  res.clearCookie(SESSION_COOKIE, cookieOptions(cfg));
}

// ---------------------------------------------------------------------- CSRF
function safeEqual(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string') return false;
  const ba = Buffer.from(a);
  const bb = Buffer.from(b);
  return ba.length === bb.length && ba.length > 0 && crypto.timingSafeEqual(ba, bb);
}

function csrfValid(req) {
  return Boolean(req.session) && safeEqual(req.body && req.body.csrf_token, req.session.csrfToken);
}

module.exports = {
  SESSION_COOKIE, PRELOGIN_COOKIE, MAX_FAILED_LOGINS, LOCKOUT,
  hashPassword, verifyPassword, createSession, loadSession, revokeSession, revokeAllSessions,
  setSessionCookie, clearSessionCookie, cookieOptions, csrfValid, safeEqual, sha256,
};
