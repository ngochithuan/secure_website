'use strict';
/** Authentication and session tests (T01-T05 mandatory, T21-T24 original). */
const assert = require('node:assert/strict');
const argon2 = require('argon2');
const {
  PASSWORDS, sec, client, asUser, ids, q1, qAll, lastAudit, fmtAudit, setCookieHeader, request, getApp,
} = require('./support/helpers');

const GENERIC = 'Invalid username or password.';
const attrs = (sc) => sc.split(';').slice(1).map((p) => p.trim()).join('; ');

describe('Authentication', () => {
  sec({ id: 'T01', category: 'Authentication', role: 'Student (sv001)', pre: 'Active account sv001 exists',
    action: 'POST /login with correct username and password', expected: 'Login succeeds' }, async (ev) => {
    const c = client();
    const r = await c.login('sv001');
    const home = await c.get('/');
    ev.actual = `HTTP ${r.status} -> ${r.headers.location}; dashboard HTTP ${home.status}`;
    ev.add(`Set-Cookie: uni_session=<redacted>; ${attrs(setCookieHeader(r, 'uni_session'))}`);
    ev.add(fmtAudit(await lastAudit('LOGIN_SUCCESS')));
    assert.equal(r.status, 302);
    assert.equal(r.headers.location, '/');
    assert.equal(home.status, 200);
    assert.ok(home.text.includes('Welcome, Nguyen Van An'));
  });

  sec({ id: 'T02', category: 'Authentication', role: 'Anonymous', pre: "Account sv001 exists; account 'ghost' does not",
    action: 'POST /login with wrong password, and with an unknown username',
    expected: 'Login fails with the same generic message' }, async (ev) => {
    const r1 = await client().login('sv001', 'WrongPassword#1');
    const r2 = await client().login('ghost', 'WrongPassword#1');
    const same = r1.text.includes(GENERIC) && r2.text.includes(GENERIC);
    ev.actual = `wrong pw: HTTP ${r1.status}; unknown user: HTTP ${r2.status}; same message: ${same}`;
    ev.add(`Message shown: "${GENERIC}"`);
    for (const a of await lastAudit('LOGIN_FAILURE', 2)) ev.add(fmtAudit(a));
    assert.equal(r1.status, 401);
    assert.equal(r2.status, 401);
    assert.ok(same);
    assert.ok(!r2.text.includes('ghost'));
  });

  sec({ id: 'T03', category: 'Authentication', role: 'Disabled student (sv004)', pre: 'sv004 has is_active = FALSE',
    action: 'POST /login with sv004 and its correct password',
    expected: 'Login fails (generic message, no session)' }, async (ev) => {
    const r = await client().login('sv004');
    const a = await lastAudit('LOGIN_FAILURE');
    const cookie = Boolean(setCookieHeader(r, 'uni_session'));
    ev.actual = `HTTP ${r.status}; generic message: ${r.text.includes(GENERIC)}; session cookie set: ${cookie}`;
    ev.add(fmtAudit(a));
    assert.equal(r.status, 401);
    assert.ok(r.text.includes(GENERIC));
    assert.ok(!cookie);
    assert.equal(a.details.reason, 'account_disabled');
  });

  sec({ id: 'T04', category: 'Authentication', role: 'Student (sv002)', pre: 'sv002 logged in; session cookie captured',
    action: 'POST /logout, then replay the old session cookie on GET /students/<own id>',
    expected: 'Request is rejected (redirect to login); session revoked in DB' }, async (ev) => {
    const c = client();
    await c.login('sv002');
    const token = c.sessionToken;
    const sid = await ids.student('SV002');
    const before = await c.get(`/students/${sid}`);
    const out = await c.post('/logout');
    const replay = await request(getApp()).get(`/students/${sid}`).set('Cookie', `uni_session=${token}`);
    const { n } = await q1(`SELECT count(*)::int AS n FROM sessions s JOIN users u ON u.id=s.user_id
                             WHERE u.username='sv002' AND revoked_at IS NOT NULL`);
    ev.actual = `before logout HTTP ${before.status}; logout HTTP ${out.status}; replay HTTP ${replay.status} -> ${replay.headers.location}`;
    ev.add(`revoked sessions for sv002 in DB: ${n}`);
    ev.add(fmtAudit(await lastAudit('LOGOUT')));
    assert.equal(before.status, 200);
    assert.equal(replay.status, 302);
    assert.ok(replay.headers.location.endsWith('/login'));
    assert.ok(!replay.text.includes('SV002'));
    assert.ok(n >= 1);
  });

  sec({ id: 'T05', category: 'Authentication', role: 'DB inspection (schema owner)', pre: 'Seed users loaded',
    action: 'SELECT username, password_hash FROM users',
    expected: 'No plaintext passwords; Argon2id hashes only' }, async (ev) => {
    const rows = await qAll('SELECT username, password_hash FROM users ORDER BY id');
    const plain = new Set(Object.values(PASSWORDS));
    for (const r of rows.slice(0, 3)) ev.add(`${r.username}: ${r.password_hash.slice(0, 60)}...`);
    const bad = rows.filter((r) => !r.password_hash.startsWith('$argon2id$')
      || [...plain].some((p) => r.password_hash.includes(p))).map((r) => r.username);
    let verified = true;
    for (const r of rows) {
      if (PASSWORDS[r.username]) verified = verified && await argon2.verify(r.password_hash, PASSWORDS[r.username]);
    }
    ev.actual = `${rows.length} rows, ${rows.length - bad.length} Argon2id hashes, plaintext found: ${bad.length}; hashes verify: ${verified}`;
    assert.deepEqual(bad, []);
    assert.ok(verified);
  });

  sec({ id: 'T21', category: 'Authentication', role: 'Anonymous attacker', pre: "Fresh user 'lockme' (no role) exists",
    action: "6 wrong passwords for 'lockme', then the CORRECT password",
    expected: 'Account temporarily locked after 5 failures; correct password still rejected with generic message' }, async (ev) => {
    const admin = await asUser('admin');
    await admin.post('/admin/users/new', { username: 'lockme', full_name: 'Lock Test', password: 'LockMe#Pass2026' });
    const codes = [];
    for (let i = 0; i < 6; i += 1) codes.push((await client().login('lockme', `Wrong#${i}xxxxxx`)).status);
    const final = await client().login('lockme', 'LockMe#Pass2026');
    const row = await q1("SELECT failed_logins, locked_until > now() AS locked FROM users WHERE username='lockme'");
    ev.actual = `failures [${codes}]; correct password afterwards HTTP ${final.status}; locked=${row.locked}`;
    ev.add(fmtAudit(await lastAudit('LOGIN_FAILURE')));
    assert.ok(codes.every((c) => c === 401));
    assert.equal(final.status, 401);
    assert.ok(final.text.includes(GENERIC));
    assert.equal(row.locked, true);
  });

  sec({ id: 'T22', category: 'Authentication', role: 'Student (sv003)', pre: 'sv003 active',
    action: 'Log in; inspect Set-Cookie flags and the sessions table',
    expected: 'Cookie HttpOnly + SameSite=Strict; DB stores only SHA-256 of token' }, async (ev) => {
    const c = client();
    const r = await c.login('sv003');
    const sc = setCookieHeader(r, 'uni_session');
    const { n } = await q1('SELECT count(*)::int AS n FROM sessions WHERE token_hash=$1', [c.sessionToken]);
    ev.actual = `HttpOnly=${sc.includes('HttpOnly')}; SameSite=Strict=${sc.includes('SameSite=Strict')}; raw token stored in DB: ${n > 0}`;
    ev.add(`cookie attrs: ${attrs(sc)}`);
    assert.ok(sc.includes('HttpOnly'));
    assert.ok(sc.includes('SameSite=Strict'));
    assert.equal(n, 0);
  });

  sec({ id: 'T23', category: 'Authentication', role: 'Student (sv001)', pre: 'sv001 logged in',
    action: 'POST /students/<own>/contact WITHOUT csrf_token (forged cross-site request)',
    expected: 'HTTP 400; record unchanged' }, async (ev) => {
    const c = await asUser('sv001');
    const sid = await ids.student('SV001');
    const before = (await q1('SELECT phone FROM students WHERE id=$1', [sid])).phone;
    const r = await c.post(`/students/${sid}/contact`, { phone: '0999999999' }, { csrf: false });
    const after = (await q1('SELECT phone FROM students WHERE id=$1', [sid])).phone;
    ev.actual = `HTTP ${r.status}; phone before=${before} after=${after}`;
    assert.equal(r.status, 400);
    assert.equal(before, after);
  });

  sec({ id: 'T24', category: 'Authentication', role: 'Administrator + Student (sv003)', pre: 'sv003 has an active session',
    action: 'Admin disables sv003; sv003 then reuses its session',
    expected: 'Session rejected immediately; USER_DISABLE logged' }, async (ev) => {
    const student = await asUser('sv003');
    const admin = await asUser('admin');
    const uid = await ids.user('sv003');
    const d = await admin.post(`/admin/users/${uid}/status`, { action: 'disable' });
    const r = await student.get('/');
    const a = await lastAudit('USER_DISABLE');
    await admin.post(`/admin/users/${uid}/status`, { action: 'enable' }); // restore for other tests
    ev.actual = `disable HTTP ${d.status}; student request afterwards HTTP ${r.status} -> ${r.headers.location}`;
    ev.add(fmtAudit(a));
    assert.equal(d.status, 302);
    assert.equal(r.status, 302);
    assert.ok(r.headers.location.endsWith('/login'));
    assert.equal(a.target, 'user:sv003');
    assert.equal(a.actor_username, 'admin');
  });
});
