'use strict';
/**
 * Repeatable evidence capture.
 *
 * Rebuilds the test database, drives the application through the scenarios
 * required by the assignment (as each role), saves the rendered pages to
 * evidence/html/ and converts them to PNG screenshots in
 * evidence/screenshots/ with headless Chromium. A description of every
 * screenshot (what it shows, user/role, request, HTTP status) is written
 * to evidence/evidence.txt.
 *
 *     npm run evidence        (run `npm test` first to refresh test-results.md)
 */
const fs = require('fs');
const path = require('path');
const { execFileSync, spawnSync } = require('child_process');
const request = require('supertest');
const h = require('./support/helpers');

const OUT_HTML = path.join(h.ROOT, 'evidence', 'html');
const OUT_PNG = path.join(h.ROOT, 'evidence', 'screenshots');
const CSS = fs.readFileSync(path.join(h.ROOT, 'source', 'public', 'style.css'), 'utf8');

const esc = (s) => String(s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
  .replace(/"/g, '&quot;').replace(/'/g, '&#39;');

function findChrome() {
  for (const c of ['chromium', 'google-chrome', 'chromium-browser', 'google-chrome-stable']) {
    const r = spawnSync('which', [c], { encoding: 'utf8' });
    if (r.status === 0) return r.stdout.trim();
  }
  return null;
}

const pages = [];
const notes = [];
function save(name, title, who, req, resOrHtml, status) {
  let body = typeof resOrHtml === 'string' ? resOrHtml : resOrHtml.text;
  const st = status !== undefined ? status : resOrHtml.status;
  body = body.replace(/<link rel="stylesheet"[^>]*>/, `<style>${CSS}</style>`);
  notes.push(`${name}.png\n  Description: ${title}\n  User/role:   ${who}\n  Request:     ${req}\n  Result:      HTTP ${st}\n`);
  const p = path.join(OUT_HTML, `${name}.html`);
  fs.writeFileSync(p, body);
  pages.push(p);
}

const textPage = (title, pre) => '<!doctype html><html><head><meta charset="utf-8"><link rel="stylesheet" href="x"></head>'
  + `<body><main><h1>${esc(title)}</h1><pre style="background:#fff;border:1px solid #dde2ec;padding:1rem;`
  + `font-size:12px;white-space:pre-wrap">${esc(pre)}</pre></main></body></html>`;

function psql(sql, owner = true) {
  const user = owner ? process.env.DB_OWNER_USER : process.env.DB_APP_USER;
  const r = spawnSync('psql', ['-X', '-h', process.env.DB_HOST || '127.0.0.1', '-U', user, '-d', h.TEST_DB,
    '-c', 'SET search_path=uni', '-c', sql], {
    encoding: 'utf8',
    env: { ...process.env, PGPASSWORD: owner ? process.env.DB_OWNER_PASSWORD : process.env.DB_APP_PASSWORD },
  });
  return `$ psql -U ${user} -d ${h.TEST_DB} -c "${sql}"\n\n${r.stdout}${r.stderr}`;
}

async function main() {
  fs.mkdirSync(OUT_HTML, { recursive: true });
  fs.mkdirSync(OUT_PNG, { recursive: true });
  execFileSync('bash', [path.join(h.ROOT, 'database', 'setup_db.sh'), h.TEST_DB], { stdio: ['ignore', 'ignore', 'inherit'] });
  const { ids } = h;

  // --- authentication
  save('01-login-page', 'Login form', 'anonymous', 'GET /login', await h.client().get('/login'));
  save('02-login-failed-generic', 'Wrong password -> generic message', 'anonymous',
    'POST /login username=sv001 password=<wrong>', await h.client().login('sv001', 'Wrong#Password1'));
  save('03-login-disabled-account', 'Disabled account sv004 -> same generic message', 'anonymous',
    'POST /login username=sv004 password=<correct>', await h.client().login('sv004'));

  // --- users / roles
  const admin = await h.asUser('admin');
  await admin.post('/admin/users/new', { username: 'demo.registrar', full_name: 'Demo Registrar', password: 'DemoReg#Pass2026' });
  await admin.post(`/admin/users/${await ids.user('newstaff')}/roles`, { role: 'REGISTRAR', action: 'assign' });
  save('04-admin-users-roles', 'Created users and role assignments (role REGISTRAR assigned to newstaff)', 'admin [ADMIN]',
    'POST /admin/users/new; POST /admin/users/<id>/roles; GET /admin/users', await admin.get('/admin/users'));
  const aud = await h.asUser('auditor');
  save('05-acl-configuration', 'Access-control configuration (read-only)', 'auditor [AUDITOR]', 'GET /acl', await aud.get('/acl'));

  // --- authorized operations
  const st = await h.asUser('sv001');
  const sv001 = await ids.student('SV001');
  save('06-student-own-grades', 'AUTHORIZED: student views own grades', 'sv001 [STUDENT]',
    `GET /students/${sv001}/grades`, await st.get(`/students/${sv001}/grades`));
  const lec = await h.asUser('lec.nguyen');
  const cid = await ids.course('IS301');
  await lec.post(`/courses/${cid}/grades`, { enrollment_id: await ids.enrollment('SV002', 'IS301'), score: '7.75' });
  save('07-lecturer-roster-grade-saved', 'AUTHORIZED: lecturer views assigned roster and updates grade (SV002 -> 7.75)',
    'lec.nguyen [LECTURER]', `POST /courses/${cid}/grades; GET /courses/${cid}`, await lec.get(`/courses/${cid}`));
  const reg = await h.asUser('registrar');
  await reg.post('/enrollments', { student_id: await ids.student('SV003'), course_id: cid });
  save('08-registrar-enrollment', 'AUTHORIZED: registrar created enrollment SV003 -> IS301', 'registrar [REGISTRAR]',
    `POST /enrollments; GET /courses/${cid}`, await reg.get(`/courses/${cid}`));

  // --- rejected operations
  const other = await ids.student('SV002');
  save('09-denied-idor', 'REJECTED: student changes record id to another student (IDOR)', 'sv001 [STUDENT]',
    `GET /students/${other}/grades`, await st.get(`/students/${other}/grades`));
  save('10-denied-student-grade-post', 'REJECTED: student submits grade modification directly', 'sv001 [STUDENT]',
    `POST /courses/${cid}/grades enrollment_id=<own> score=10`,
    await st.post(`/courses/${cid}/grades`, { enrollment_id: await ids.enrollment('SV001', 'IS301'), score: '10' }));
  const db201 = await ids.course('DB201');
  save('11-denied-lecturer-unassigned', 'REJECTED: lecturer modifies grade in unassigned course DB201', 'lec.nguyen [LECTURER]',
    `POST /courses/${db201}/grades score=2`,
    await lec.post(`/courses/${db201}/grades`, { enrollment_id: await ids.enrollment('SV003', 'DB201'), score: '2' }));
  save('12-denied-registrar-grade', 'REJECTED: registrar modifies a grade', 'registrar [REGISTRAR]',
    `POST /courses/${db201}/grades score=10`,
    await reg.post(`/courses/${db201}/grades`, { enrollment_id: await ids.enrollment('SV001', 'DB201'), score: '10' }));
  save('13-denied-admin-grades', 'REJECTED: administrator (no other role) views grades', 'admin [ADMIN]',
    `GET /students/${sv001}/grades`, await admin.get(`/students/${sv001}/grades`));
  save('14-denied-auditor-edit', 'REJECTED: auditor modifies a student record', 'auditor [AUDITOR]',
    `POST /students/${sv001}/edit full_name=Hacked`, await aud.post(`/students/${sv001}/edit`, { full_name: 'Hacked' }));

  // --- injection
  save('15-sqli-login', 'SQL injection in login -> rejected, no DB error', 'anonymous',
    "POST /login username=\"admin' OR '1'='1' --\"", await h.client().login("admin' OR '1'='1' --", "x' OR '1'='1"));
  save('16-sqli-search', 'SQL injection in search -> treated as literal text, 0 rows, no error', 'registrar [REGISTRAR]',
    "GET /students?q=' OR 1=1; DROP TABLE students; --",
    await reg.get('/students', { q: "' OR 1=1; DROP TABLE students; --" }));
  await st.post(`/students/${sv001}/contact`, {
    email: 'an.nv@student.uni.edu', phone: '0901000001', address: "<script>alert('XSS')</script><img src=x onerror=alert(1)>",
  });
  save('17-xss-escaped', 'Stored XSS payload in address is HTML-encoded (does not execute)', 'registrar [REGISTRAR]',
    `GET /students/${sv001}`, await reg.get(`/students/${sv001}`));
  save('18-invalid-grade', 'Input validation: score=11 rejected', 'lec.nguyen [LECTURER]', `POST /courses/${cid}/grades score=11`,
    await lec.post(`/courses/${cid}/grades`, { enrollment_id: await ids.enrollment('SV001', 'IS301'), score: '11' }));

  // --- logout + session reuse
  const tok = st.sessionToken;
  await st.post('/logout');
  const replay = await request(h.getApp()).get('/').set('Cookie', `uni_session=${tok}`).redirects(1);
  save('19-session-reuse-after-logout', 'Old session cookie replayed after logout -> back to login page', 'sv001 (logged out)',
    'GET / with old uni_session cookie (redirect followed)', replay);

  // --- database evidence
  save('20-hashed-passwords', 'Password column holds Argon2id hashes only', 'schema owner (psql)',
    'SELECT username, password_hash FROM users', textPage('users table',
      psql("SELECT username, is_active, left(password_hash, 70) || '...' AS password_hash FROM users ORDER BY id")), 200);
  save('21-db-privileges', 'Least-privilege grants of the application account uni_app', 'schema owner (psql)',
    'privilege queries on information_schema', textPage('Table privileges',
      `${psql("SELECT table_name, string_agg(privilege_type, ', ' ORDER BY privilege_type) AS privileges FROM information_schema.role_table_grants WHERE grantee='uni_app' GROUP BY table_name ORDER BY 1")}\n`
      + psql("SELECT table_name, column_name, privilege_type FROM information_schema.column_privileges WHERE grantee='uni_app' AND privilege_type='UPDATE' ORDER BY 1,2")), 200);
  save('22-audit-append-only', 'uni_app cannot UPDATE/DELETE audit_log; trigger blocks even the owner', 'uni_app / uni_owner (psql)',
    'UPDATE / DELETE audit_log', textPage('Audit-log tampering attempts',
      `${psql('DELETE FROM audit_log', false)}\n${psql("UPDATE audit_log SET result='SUCCESS' WHERE id=1")}`), 200);

  // --- audit log
  save('23-audit-log', 'Security audit log (auditor view)', 'auditor [AUDITOR]', 'GET /audit', await aud.get('/audit'));
  save('24-audit-log-denied-verified', 'Rejected actions in the audit log + hash-chain verification', 'auditor [AUDITOR]',
    'GET /audit?result=DENIED&verify=1', await aud.get('/audit', { result: 'DENIED', verify: '1' }));

  // --- test results (all cell text is HTML-encoded: it contains attack payloads)
  const md = path.join(h.ROOT, 'evidence', 'test-results.md');
  if (fs.existsSync(md)) {
    const text = fs.readFileSync(md, 'utf8');
    const rows = text.split('\n').filter((l) => l.startsWith('|'))
      .map((l) => l.split(/(?<!\\)\|/).slice(1, -1).map((c) => c.trim().replace(/\\\|/g, '|')));
    const tables = [];
    let cur = [];
    for (const r of rows) {
      if (r.every((c) => /^-*$/.test(c))) continue;
      if (cur.length && r.length !== cur[0].length) { tables.push(cur); cur = []; }
      cur.push(r);
    }
    tables.push(cur);
    const cell = (c) => esc(c).replace(/&lt;br&gt;/g, '<br>');
    let htm = '';
    for (const t of tables) {
      htm += `<table class="small"><tr>${t[0].map((c) => `<th>${cell(c)}</th>`).join('')}</tr>`;
      for (const r of t.slice(1)) htm += `<tr>${r.map((c) => `<td>${cell(c)}</td>`).join('')}</tr>`;
      htm += '</table><br>';
    }
    const head = esc(text.split('|')[0]).replace(/\n/g, '<br>');
    save('25-security-test-results', 'Automated security test results (mocha)', 'mocha', 'npm test',
      `<!doctype html><html><head><meta charset="utf-8"><link rel="stylesheet" href="x"></head><body><main style="max-width:1900px">${head}${htm}</main></body></html>`, 200);
  }

  await h.closeDb();
  await h.closeApp();

  fs.writeFileSync(path.join(h.ROOT, 'evidence', 'evidence.txt'),
    'EVIDENCE SCREENSHOTS - University Records System\n'
    + 'Files are in evidence/screenshots/. Regenerate with: npm run evidence\n\n'
    + notes.join('\n'));

  const chrome = findChrome();
  if (!chrome) {
    console.log('Chromium not found: HTML saved in evidence/html only');
    return;
  }
  for (const p of pages) {
    const base = path.basename(p, '.html');
    let size = '1280,900';
    if (base.startsWith('25-')) size = '1800,3000';
    else if (/^(21|23|24)-/.test(base)) size = '1500,1400';
    const r = spawnSync(chrome, ['--headless=new', '--disable-gpu', '--no-sandbox', '--hide-scrollbars',
      `--window-size=${size}`, `--screenshot=${path.join(OUT_PNG, `${base}.png`)}`, `file://${p}`],
    { stdio: 'ignore', timeout: 120000 });
    console.log(r.status === 0 ? 'captured' : 'FAILED  ', base);
  }
}

main().catch((e) => { console.error(e); process.exit(1); });
