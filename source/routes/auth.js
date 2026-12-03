'use strict';
const crypto = require('crypto');
const express = require('express');
const security = require('../lib/security');
const { logEvent } = require('../lib/audit');
const { loginRequired } = require('../lib/authz');

const router = express.Router();
const GENERIC_LOGIN_ERROR = 'Invalid username or password.';

function loginPage(req, res, error = null, status = 200) {
  const token = crypto.randomBytes(32).toString('hex');
  res.cookie(security.PRELOGIN_COOKIE, token, security.cookieOptions(req.app.locals.cfg, 30 * 60 * 1000));
  return res.status(status).render('login', { error, preloginCsrf: token });
}

router.get('/login', (req, res) => {
  if (req.user) return res.redirect('/');
  return loginPage(req, res);
});

router.post('/login', async (req, res) => {
  const body = req.body || {};
  const username = typeof body.username === 'string' ? body.username.trim().toLowerCase().slice(0, 32) : '';
  const password = typeof body.password === 'string' && body.password.length <= 128 ? body.password : '';
  const db = req.db;

  const user = await db.one(
    `SELECT id, username, full_name, password_hash, is_active, failed_logins,
            (locked_until IS NOT NULL AND locked_until > now()) AS locked
       FROM users WHERE username = $1`, [username]);

  // Always run Argon2 verification (dummy hash for unknown users) so the
  // response time does not reveal whether the username exists.
  const ok = await security.verifyPassword(user ? user.password_hash : null, password);

  let reason = null;
  if (!user) reason = 'unknown_user';
  else if (user.locked) reason = 'account_locked';
  else if (!ok) reason = 'bad_password';
  else if (!user.is_active) reason = 'account_disabled';

  if (reason) {
    await db.rollback();
    if (reason === 'bad_password') {
      await db.query(
        `UPDATE users SET failed_logins = failed_logins + 1,
                locked_until = CASE WHEN failed_logins + 1 >= $1
                                    THEN now() + $2::interval ELSE locked_until END
          WHERE id = $3`, [security.MAX_FAILED_LOGINS, security.LOCKOUT, user.id]);
    }
    const actor = user ? { id: user.id, username: user.username } : null;
    await logEvent(req, 'LOGIN_FAILURE', 'FAILURE', `user:${username || '-'}`, { reason }, actor);
    await db.commit();
    // Same message for every failure reason (no username enumeration).
    return loginPage(req, res, GENERIC_LOGIN_ERROR, 401);
  }

  await db.query('UPDATE users SET failed_logins = 0, locked_until = NULL WHERE id = $1', [user.id]);
  const token = await security.createSession(db, user.id);
  await logEvent(req, 'LOGIN_SUCCESS', 'SUCCESS', `user:${user.username}`, {},
    { id: user.id, username: user.username });
  await db.commit();
  security.setSessionCookie(res, req.app.locals.cfg, token);
  res.clearCookie(security.PRELOGIN_COOKIE, security.cookieOptions(req.app.locals.cfg));
  return res.redirect('/');
});

router.post('/logout', loginRequired, async (req, res) => {
  await security.revokeSession(req.db, req.session.tokenHash);
  await logEvent(req, 'LOGOUT', 'SUCCESS', `user:${req.user.username}`);
  await req.db.commit();
  security.clearSessionCookie(res, req.app.locals.cfg);
  return res.redirect('/login');
});

module.exports = router;
