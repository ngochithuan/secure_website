'use strict';
/**
 * Test harness shared by all security tests.
 *
 * Every test is declared with sec({id, category, role, pre, action, expected}, fn).
 * The test body fills in ev.actual and ev.add(evidence). After the run,
 * evidence/test-results.{md,json} are written with the actual result and
 * PASS/FAIL status of every test (see global-setup.js).
 */
const fs = require('fs');
const path = require('path');
const request = require('supertest');
const { Client: PgClient } = require('pg');

const ROOT = path.resolve(__dirname, '..', '..');
require('dotenv').config({ path: path.join(ROOT, '.env'), quiet: true });

const TEST_DB = process.env.DB_TEST_NAME || 'unirecords_test';
const EVIDENCE_DIR = path.join(ROOT, 'evidence');

const PASSWORDS = {
  admin: 'Admin#Demo2026', auditor: 'Auditor#Demo2026', registrar: 'Registrar#Demo2026',
  'lec.nguyen': 'Lecturer#Demo2026', 'lec.tran': 'Lecturer#Demo2026',
  sv001: 'Student#Demo2026', sv002: 'Student#Demo2026', sv003: 'Student#Demo2026',
  sv004: 'Student#Demo2026', 'ta.khoa': 'Student#Demo2026', newstaff: 'Staff#Demo2026',
};

// ------------------------------------------------------------------ app
let app = null;
function getApp() {
  if (!app) {
    const { createApp } = require(path.join(ROOT, 'source', 'app'));
    app = createApp({ DB_NAME: TEST_DB });
  }
  return app;
}
async function closeApp() {
  if (app) await app.close();
  app = null;
}

// ------------------------------------------------------------ metadata
const RESULTS = [];

class Evidence {
  constructor() { this.actual = ''; this.evidence = []; }
  add(line) { this.evidence.push(String(line)); }
}

function sec(meta, fn) {
  it(`${meta.id} [${meta.category}] ${meta.expected}`, async function () {
    const ev = new Evidence();
    try {
      await fn(ev);
      RESULTS.push({ ...meta, actual: ev.actual, status: 'PASS', evidence: ev.evidence });
    } catch (err) {
      const msg = `ASSERTION FAILED: ${String(err.message).split('\n')[0].slice(0, 300)}`;
      RESULTS.push({ ...meta, actual: ev.actual ? `${ev.actual} | ${msg}` : msg, status: 'FAIL', evidence: ev.evidence });
      throw err;
    }
  });
}

function writeResults() {
  if (!RESULTS.length) return;
  fs.mkdirSync(EVIDENCE_DIR, { recursive: true });
  const rows = [...RESULTS].sort((a, b) => Number(a.id.slice(1)) - Number(b.id.slice(1)));
  const pad = (n) => String(n).padStart(2, '0');
  const d = new Date();
  const when = `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`;
  fs.writeFileSync(path.join(EVIDENCE_DIR, 'test-results.json'),
    JSON.stringify({ generated: when, results: rows }, null, 2));
  const passed = rows.filter((r) => r.status === 'PASS').length;
  const cats = {};
  for (const r of rows) {
    cats[r.category] = cats[r.category] || [0, 0];
    cats[r.category][0] += 1;
    cats[r.category][1] += r.status === 'PASS' ? 1 : 0;
  }
  const esc = (s) => String(s).replace(/\|/g, '\\|').replace(/\n/g, ' ');
  const md = ['# Security test results', '', `Generated: ${when}  `, 'Command: `npm test`  ',
    `Result: **${passed}/${rows.length} passed**`, '', '| Category | Tests | Passed |', '|---|---|---|',
    ...Object.entries(cats).map(([c, [n, p]]) => `| ${c} | ${n} | ${p} |`), '',
    '| ID | Category | Preconditions | User / role | Request / action | Expected result | Actual result | Status | Evidence |',
    '|---|---|---|---|---|---|---|---|---|',
    ...rows.map((r) => `| ${[r.id, r.category, r.pre, r.role, r.action, r.expected, r.actual, r.status,
      r.evidence.join('<br>')].map(esc).join(' | ')} |`)];
  fs.writeFileSync(path.join(EVIDENCE_DIR, 'test-results.md'), `${md.join('\n')}\n`);
}

// ------------------------------------------------------------- clients
const CSRF_RE = /name="csrf_token" value="([0-9a-f]{64})"/;
const csrfFrom = (html) => { const m = CSRF_RE.exec(html || ''); return m ? m[1] : ''; };

function cookieFrom(res, name) {
  for (const c of res.headers['set-cookie'] || []) {
    const [pair] = c.split(';');
    const i = pair.indexOf('=');
    if (pair.slice(0, i) === name) return decodeURIComponent(pair.slice(i + 1));
  }
  return null;
}
const setCookieHeader = (res, name) => (res.headers['set-cookie'] || []).find((c) => c.startsWith(`${name}=`)) || '';

/** Wrapper over a supertest agent (keeps cookies) that handles CSRF tokens. */
class Client {
  constructor() {
    this.agent = request.agent(getApp());
    this.csrf = '';
    this.sessionToken = null;
  }

  async login(username, password) {
    const page = await this.agent.get('/login');
    const pw = password === undefined ? (PASSWORDS[username] || '') : password;
    const r = await this.agent.post('/login').type('form')
      .send({ username, password: pw, csrf_token: csrfFrom(page.text) });
    if (r.status === 302) {
      this.sessionToken = cookieFrom(r, 'uni_session');
      this.csrf = csrfFrom((await this.agent.get('/')).text);
    }
    return r;
  }

  get(url, query) {
    const q = this.agent.get(url);
    return query ? q.query(query) : q;
  }

  post(url, data = {}, { csrf = true } = {}) {
    const body = {};
    for (const [k, v] of Object.entries(data)) body[k] = String(v);
    if (csrf && body.csrf_token === undefined) body.csrf_token = this.csrf;
    return this.agent.post(url).type('form').send(body);
  }
}

const client = () => new Client();
async function asUser(username) {
  const c = new Client();
  const r = await c.login(username);
  if (r.status !== 302) throw new Error(`login as ${username} failed (${r.status})`);
  return c;
}

// ------------------------------------------------------------------ DB
async function connect(kind) {
  const owner = kind === 'owner';
  const c = new PgClient({
    host: process.env.DB_HOST || '127.0.0.1',
    port: Number(process.env.DB_PORT || 5432),
    database: TEST_DB,
    user: owner ? (process.env.DB_OWNER_USER || 'uni_owner') : (process.env.DB_APP_USER || 'uni_app'),
    password: owner ? process.env.DB_OWNER_PASSWORD : process.env.DB_APP_PASSWORD,
    options: '-c search_path=uni',
  });
  await c.connect();
  return c;
}

let ownerConn = null;
/** Connection as the schema owner, used by tests to inspect state. */
async function ownerDb() {
  if (!ownerConn) ownerConn = await connect('owner');
  return ownerConn;
}
async function closeDb() {
  if (ownerConn) await ownerConn.end();
  ownerConn = null;
}

async function q1(sql, params = []) {
  const db = await ownerDb();
  const r = await db.query(sql, params);
  return r.rows[0] || null;
}
async function qAll(sql, params = []) {
  return (await (await ownerDb()).query(sql, params)).rows;
}

const ids = {
  student: async (code) => (await q1('SELECT id FROM students WHERE student_code=$1', [code])).id,
  course: async (code) => (await q1('SELECT id FROM courses WHERE code=$1', [code])).id,
  user: async (name) => (await q1('SELECT id FROM users WHERE username=$1', [name])).id,
  enrollment: async (sc, cc) => {
    const r = await q1(`SELECT e.id FROM enrollments e JOIN students s ON s.id=e.student_id
                         JOIN courses c ON c.id=e.course_id WHERE s.student_code=$1 AND c.code=$2`, [sc, cc]);
    return r ? r.id : null;
  },
  score: async (eid) => {
    const r = await q1('SELECT score FROM grades WHERE enrollment_id=$1', [eid]);
    return r ? r.score : null;
  },
};

async function lastAudit(eventType, n = 1) {
  const rows = await qAll('SELECT * FROM audit_log WHERE event_type=$1 ORDER BY id DESC LIMIT $2', [eventType, n]);
  return n === 1 ? rows[0] : rows;
}

function fmtAudit(r) {
  if (!r) return 'audit: <none>';
  const t = r.ts.toTimeString().slice(0, 8);
  return `audit#${r.id} ${t} actor=${r.actor_username} event=${r.event_type} target=${r.target} `
    + `result=${r.result} details=${JSON.stringify(r.details)}`;
}

module.exports = {
  ROOT, TEST_DB, PASSWORDS, getApp, closeApp, sec, writeResults, Client, client, asUser,
  connect, ownerDb, closeDb, q1, qAll, ids, lastAudit, fmtAudit, csrfFrom, cookieFrom, setCookieHeader,
  request,
};
