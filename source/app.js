'use strict';
/** University Records System: secure Express application factory. */
const path = require('path');
const crypto = require('crypto');
const express = require('express');
const cookieParser = require('cookie-parser');
const nunjucks = require('nunjucks');

const ROOT = path.resolve(__dirname, '..');
require('dotenv').config({ path: path.join(ROOT, '.env'), quiet: true });

const { createPool, RequestDb } = require('./lib/db');
const security = require('./lib/security');
const { HttpError, hasPerm, loadPermissions } = require('./lib/authz');

function loadConfig(overrides = {}) {
  const env = process.env;
  return {
    SECRET_KEY: env.SECRET_KEY || crypto.randomBytes(32).toString('hex'),
    DB_HOST: env.DB_HOST || '127.0.0.1',
    DB_PORT: Number(env.DB_PORT || 5432),
    DB_NAME: env.DB_NAME || 'unirecords',
    DB_APP_USER: env.DB_APP_USER || 'uni_app',
    DB_APP_PASSWORD: env.DB_APP_PASSWORD || '',
    SESSION_COOKIE_SECURE: env.SESSION_COOKIE_SECURE === '1',
    ...overrides,
  };
}

const pad = (n) => String(n).padStart(2, '0');
const fmtDate = (d) => (d instanceof Date
  ? `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}` : (d || ''));
const fmtDateTime = (d) => (d instanceof Date
  ? `${fmtDate(d)} ${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}` : (d || ''));

function createApp(overrides = {}) {
  const cfg = loadConfig(overrides);
  const pool = createPool(cfg);
  const app = express();
  app.locals.cfg = cfg;
  app.locals.pool = pool;

  app.disable('x-powered-by');
  app.set('env', 'production'); // never render stack traces
  app.set('trust proxy', false);

  // Nunjucks with autoescape ON: all output is HTML-encoded by default.
  const env = nunjucks.configure(path.join(__dirname, 'views'), { autoescape: true, express: app, noCache: false });
  env.addFilter('date', fmtDate);
  env.addFilter('datetime', fmtDateTime);
  app.set('view engine', 'njk');

  // ---- security headers on every response
  app.use((req, res, next) => {
    res.set({
      'Content-Security-Policy': "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
        + "object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'",
      'X-Content-Type-Options': 'nosniff',
      'X-Frame-Options': 'DENY',
      'Referrer-Policy': 'no-referrer',
      'Cache-Control': 'no-store',
      'Permissions-Policy': 'camera=(), microphone=(), geolocation=()',
    });
    if (cfg.SESSION_COOKIE_SECURE) res.set('Strict-Transport-Security', 'max-age=31536000; includeSubDomains');
    next();
  });

  app.use('/static', express.static(path.join(__dirname, 'public'), { index: false, dotfiles: 'deny' }));
  app.use(cookieParser(cfg.SECRET_KEY));
  // Bodies limited to 64 KB; extended=false -> no nested objects (prototype-pollution safe).
  app.use(express.urlencoded({ extended: false, limit: '64kb', parameterLimit: 50 }));

  // ---- per-request DB handle, session and permissions
  app.use(async (req, res, next) => {
    req.db = new RequestDb(pool);
    let released = false;
    const release = () => { if (!released) { released = true; req.db.release(); } };
    res.on('finish', release);
    res.on('close', release);

    req.user = null; req.session = null; req.roles = []; req.perms = new Set();
    const s = await security.loadSession(req);
    if (s) {
      req.user = s.user;
      req.session = s.session;
      Object.assign(req, await loadPermissions(req.db, s.user.id));
      await req.db.rollback();
    }

    // Flash message (signed cookie, read once)
    res.locals.flashes = [];
    const flash = req.signedCookies.uni_flash;
    if (typeof flash === 'string' && flash) {
      res.locals.flashes.push(flash);
      res.clearCookie('uni_flash', security.cookieOptions(cfg));
    }
    res.flash = (msg) => res.cookie('uni_flash', msg, { ...security.cookieOptions(cfg, 60000), signed: true });

    // Template context
    res.locals.user = req.user;
    res.locals.roles = req.roles;
    res.locals.hasPerm = (p) => hasPerm(req, p);
    res.locals.csrfToken = req.session ? req.session.csrfToken : '';
    next();
  });

  // ---- CSRF: every state-changing request must carry the token bound to the
  // server-side session (or the pre-login token for the login form).
  app.use((req, res, next) => {
    if (req.method !== 'POST') return next();
    const body = req.body || {};
    if (req.path === '/login') {
      if (!security.safeEqual(req.cookies[security.PRELOGIN_COOKIE], body.csrf_token)) {
        return next(new HttpError(400, 'Invalid or missing CSRF token'));
      }
    } else if (req.user && !security.csrfValid(req)) {
      return next(new HttpError(400, 'Invalid or missing CSRF token'));
    }
    return next();
  });

  app.use(require('./routes/auth'));
  app.use(require('./routes/main'));
  app.use(require('./routes/records'));
  app.use(require('./routes/auditor'));
  app.use('/admin', require('./routes/admin'));

  app.use((req, res, next) => next(new HttpError(404)));

  // ---- generic error pages: no stack traces, SQL or configuration details
  const NAMES = { 400: 'Bad Request', 403: 'Forbidden', 404: 'Not Found', 405: 'Method Not Allowed',
    413: 'Request Entity Too Large', 500: 'Internal Server Error' };
  // eslint-disable-next-line no-unused-vars
  app.use(async (err, req, res, next) => {
    let status = Number(err.status || err.statusCode) || 500;
    if (status < 400 || status > 599) status = 500;
    let message = null;
    if (status === 400) message = err instanceof HttpError ? err.message : 'Malformed request';
    if (status >= 500) {
      const ref = crypto.randomBytes(4).toString('hex');
      console.error(`Unhandled error ref=${ref} type=${err.constructor && err.constructor.name}`);
      message = `An unexpected error occurred (reference ${ref}).`;
    }
    try { if (req.db) await req.db.rollback(); } catch { /* connection already broken */ }
    if (res.headersSent) return res.end();
    res.locals.user = res.locals.user === undefined ? null : res.locals.user;
    res.locals.hasPerm = res.locals.hasPerm || (() => false);
    res.locals.roles = res.locals.roles || [];
    res.locals.flashes = res.locals.flashes || [];
    return res.status(status).render('error', { code: status, name: NAMES[status] || 'Error', message });
  });

  app.close = () => pool.end();
  return app;
}

module.exports = { createApp, loadConfig, ROOT };
