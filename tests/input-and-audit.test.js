'use strict';
/**
 * Injection / input-validation (T18, T19, T31, T32), audit-log (T20, T33,
 * T34) and database least-privilege (T35) tests.
 */
const assert = require('node:assert/strict');
const {
  PASSWORDS, sec, client, asUser, ids, q1, qAll, lastAudit, fmtAudit, connect, ownerDb, setCookieHeader,
} = require('./support/helpers');

const LEAK_MARKERS = ['    at ', 'node_modules', 'SELECT ', 'INSERT ', 'error: ', 'DB_APP_PASSWORD',
  'uni_app', 'postgres', 'stack', '.js:'];
const countOpen = (html) => (html.match(/>Open</g) || []).length;

async function tryAll(conn, stmts) {
  const out = [];
  for (const s of stmts) {
    try {
      await conn.query(s);
      out.push([s, 'ALLOWED']);
    } catch (e) {
      out.push([s, `refused (${e.code} ${e.message.split('\n')[0].slice(0, 60)})`]);
    }
  }
  return out;
}

describe('Injection, input validation, audit log and DB privileges', () => {
  sec({ id: 'T18', category: 'Injection / input validation', role: 'Anonymous + Registrar', pre: 'students table has 5 rows',
    action: "Login with username \"admin' OR '1'='1' --\"; search q=\"' OR 1=1; DROP TABLE students; --\"",
    expected: 'No unauthorized access, no DB error, tables intact' }, async (ev) => {
    const r1 = await client().login("admin' OR '1'='1' --", "x' OR '1'='1");
    const reg = await asUser('registrar');
    const r2 = await reg.get('/students', { q: "' OR 1=1; DROP TABLE students; --" });
    const r3 = await reg.get('/students', { q: '%' }); // wildcard treated literally
    const { n } = await q1('SELECT count(*)::int AS n FROM students');
    const leaks = LEAK_MARKERS.filter((m) => (r1.text + r2.text).includes(m));
    ev.actual = `login HTTP ${r1.status} (no session); search HTTP ${r2.status}, rows=${countOpen(r2.text)}; `
      + `'%' search rows=${countOpen(r3.text)}; students still ${n}; leaks=[${leaks}]`;
    assert.equal(r1.status, 401);
    assert.equal(setCookieHeader(r1, 'uni_session'), '');
    assert.equal(r2.status, 200);
    assert.equal(countOpen(r2.text), 0);
    assert.equal(countOpen(r3.text), 0);
    assert.ok(n >= 5);
    assert.deepEqual(leaks, []);
  });

  sec({ id: 'T19', category: 'Injection / input validation', role: 'Student (sv001) then Registrar', pre: 'sv001 logged in',
    action: "Store address '<script>alert(1)</script><img src=x onerror=alert(2)>' then view the record",
    expected: 'Payload stored but rendered HTML-escaped; CSP blocks inline script' }, async (ev) => {
    const c = await asUser('sv001');
    const sid = await ids.student('SV001');
    const payload = '<script>alert(1)</script><img src=x onerror=alert(2)>';
    const w = await c.post(`/students/${sid}/contact`, { email: 'an.nv@student.uni.edu', phone: '0901000001', address: payload });
    const r = await (await asUser('registrar')).get(`/students/${sid}`);
    const csp = r.headers['content-security-policy'] || '';
    ev.actual = `store HTTP ${w.status}; raw <script> in page: ${r.text.includes('<script>alert(1)')}; `
      + `escaped present: ${r.text.includes('&lt;script&gt;alert(1)&lt;/script&gt;')}`;
    ev.add(`CSP: ${csp}`);
    assert.equal(w.status, 302);
    assert.ok(!r.text.includes('<script>alert(1)'));
    assert.ok(!r.text.includes('<img src=x'));
    assert.ok(r.text.includes('&lt;script&gt;alert(1)&lt;/script&gt;'));
    assert.ok(csp.includes("script-src 'self'"));
  });

  sec({ id: 'T31', category: 'Injection / input validation', role: 'Lecturer (lec.nguyen)', pre: 'SV001 in IS301 has a grade',
    action: "POST grade with score 'abc', '11', '-1', '1e3', 'NaN', '7.123', '', enrollment_id '1 OR 1=1'",
    expected: 'HTTP 400 for each; grade unchanged; no internal details' }, async (ev) => {
    const c = await asUser('lec.nguyen');
    const eid = await ids.enrollment('SV001', 'IS301');
    const cid = await ids.course('IS301');
    const before = await ids.score(eid);
    const results = {};
    for (const bad of ['abc', '11', '-1', '1e3', 'NaN', '7.123', '']) {
      results[bad || '<empty>'] = (await c.post(`/courses/${cid}/grades`, { enrollment_id: eid, score: bad })).status;
    }
    results['enrollment_id=1 OR 1=1'] = (await c.post(`/courses/${cid}/grades`, { enrollment_id: '1 OR 1=1', score: '5' })).status;
    const after = await ids.score(eid);
    ev.actual = `${JSON.stringify(results)}; score before=${before} after=${after}`;
    assert.deepEqual([...new Set(Object.values(results))], [400]);
    assert.equal(before, after);
  });

  sec({ id: 'T32', category: 'Injection / input validation', role: 'Registrar', pre: 'Logged in as registrar',
    action: 'GET /students/99999999999 (out-of-range id), /students/abc, malformed %-encoding, oversized 100 KB POST',
    expected: 'Generic error pages only: no stack trace, SQL, DB user or config' }, async (ev) => {
    const c = await asUser('registrar');
    const r1 = await c.get('/students/99999999999');
    const r2 = await c.get('/students/abc');
    const r3 = await c.get('/students/%E0%A4%A');
    const r4 = await c.post('/students/new', { full_name: 'x'.repeat(100000) });
    const all = [r1, r2, r3, r4];
    const leaks = LEAK_MARKERS.filter((m) => all.map((r) => r.text).join('').includes(m));
    ev.actual = `codes ${all.map((r) => r.status).join('/')}; leaked markers: [${leaks}]`;
    for (const r of all) {
      const h1 = /<h1>([\s\S]*?)<\/h1>/.exec(r.text);
      ev.add(`HTTP ${r.status} page heading: ${h1 ? h1[1].trim() : '-'}`);
    }
    assert.equal(r1.status, 404);
    assert.equal(r2.status, 404);
    assert.ok([400, 404].includes(r3.status));
    assert.equal(r4.status, 413);
    assert.deepEqual(leaks, []);
  });

  sec({ id: 'T20', category: 'Audit logging', role: 'Registrar, then Auditor', pre: 'Registrar logged in',
    action: 'Registrar POSTs a grade change (privileged action, rejected); auditor opens /audit?result=DENIED',
    expected: 'Rejection appears in audit log with actor, event, target, result=DENIED' }, async (ev) => {
    const eid = await ids.enrollment('SV003', 'SE202');
    const cid = await ids.course('SE202');
    const r = await (await asUser('registrar')).post(`/courses/${cid}/grades`, { enrollment_id: eid, score: '4' });
    const a = await lastAudit('GRADE_MODIFY_DENIED');
    const page = await (await asUser('auditor')).get('/audit', { result: 'DENIED' });
    const visible = page.text.includes(`<td>${a.id}</td>`);
    ev.actual = `action HTTP ${r.status}; audit entry #${a.id} actor=${a.actor_username} result=${a.result}; visible to auditor: ${visible}`;
    ev.add(fmtAudit(a));
    assert.equal(r.status, 403);
    assert.equal(a.actor_username, 'registrar');
    assert.equal(a.result, 'DENIED');
    assert.equal(a.target, `course:${cid}/enrollment:${eid}`);
    assert.ok(a.ts);
    assert.ok(visible);
  });

  sec({ id: 'T33', category: 'Audit logging', role: 'Various', pre: 'Previous tests executed',
    action: 'Check every required event type exists; search audit_log for passwords / session tokens',
    expected: 'All required event types present; no secrets in any log entry' }, async (ev) => {
    const c = await asUser('sv001');
    await c.post('/logout');
    const admin = await asUser('admin');
    await admin.post(`/admin/users/${await ids.user('newstaff')}/roles`, { role: 'REGISTRAR', action: 'remove' });
    const required = ['LOGIN_SUCCESS', 'LOGIN_FAILURE', 'LOGOUT', 'USER_CREATE', 'USER_DISABLE', 'ROLE_ASSIGN',
      'ROLE_REMOVE', 'GRADE_UPDATE', 'GRADE_MODIFY_DENIED', 'RECORD_ACCESS_DENIED'];
    const present = new Set((await qAll('SELECT DISTINCT event_type FROM audit_log')).map((r) => r.event_type));
    const missing = required.filter((e) => !present.has(e));
    const dump = JSON.stringify(await qAll('SELECT * FROM audit_log'));
    const tokens = (await qAll('SELECT token_hash FROM sessions')).map((r) => r.token_hash);
    const secrets = [...new Set([...Object.values(PASSWORDS), 'LockMe#Pass2026', 'WrongPassword#1'])]
      .filter((p) => dump.includes(p)).concat(tokens.filter((t) => dump.includes(t)));
    ev.actual = `missing event types: [${missing}]; secrets found in log: ${secrets.length}`;
    ev.add(`event types present: ${[...present].sort().join(', ')}`);
    assert.deepEqual(missing, []);
    assert.deepEqual(secrets, []);
  });

  sec({ id: 'T34', category: 'Audit logging', role: 'Application DB account / schema owner', pre: 'audit_log has entries',
    action: 'As uni_app: UPDATE/DELETE/TRUNCATE audit_log; as owner: UPDATE/DELETE audit_log; then verify hash chain',
    expected: 'All modifications refused; hash chain intact' }, async (ev) => {
    const app = await connect('app');
    const owner = await ownerDb();
    let results;
    try {
      results = [
        ...(await tryAll(app, ["UPDATE audit_log SET result='SUCCESS'", 'DELETE FROM audit_log', 'TRUNCATE audit_log']))
          .map(([s, r]) => [`app: ${s.split(' ')[0]}`, r]),
        ...(await tryAll(owner, ["UPDATE audit_log SET actor_username='nobody'", 'DELETE FROM audit_log WHERE id = 1']))
          .map(([s, r]) => [`owner: ${s.split(' ')[0]}`, r]),
      ];
    } finally {
      await app.end();
    }
    const page = await (await asUser('auditor')).get('/audit', { verify: '1' });
    for (const [s, r] of results) ev.add(`${s} ${r}`);
    const intact = page.text.includes('Hash chain intact');
    const refused = results.filter(([, r]) => r.startsWith('refused')).length;
    ev.actual = `${refused}/${results.length} modifications refused; hash chain intact: ${intact}`;
    assert.equal(refused, results.length);
    assert.ok(intact);
  });

  sec({ id: 'T35', category: 'Database security', role: 'Application DB account (uni_app)', pre: 'App connects as uni_app',
    action: 'As uni_app: DROP TABLE grades; CREATE TABLE; DELETE FROM grades/students; UPDATE password_hash / student_code; ALTER TABLE; SELECT pg_shadow',
    expected: 'All refused: account has only the DML privileges it needs' }, async (ev) => {
    const app = await connect('app');
    let out;
    try {
      out = await tryAll(app, ['DROP TABLE grades', 'CREATE TABLE evil(id int)', 'DELETE FROM grades',
        'DELETE FROM students', 'UPDATE users SET password_hash = password_hash',
        'UPDATE students SET student_code = student_code', 'ALTER TABLE users DISABLE TRIGGER ALL',
        'SELECT * FROM pg_shadow', 'CREATE TABLE public.evil(id int)']);
    } finally {
      await app.end();
    }
    for (const [s, r] of out) ev.add(`${s} -> ${r.split(' ').slice(0, 2).join(' ')}`);
    const allowed = out.filter(([, r]) => r === 'ALLOWED').map(([s]) => s);
    ev.actual = `${out.length - allowed.length}/${out.length} refused; allowed: [${allowed}]`;
    assert.deepEqual(allowed, []);
  });
});
