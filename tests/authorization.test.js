'use strict';
/** Authorization tests (T06-T17 mandatory, T25-T30 original). */
const assert = require('node:assert/strict');
const { sec, client, asUser, ids, q1, qAll, lastAudit, fmtAudit } = require('./support/helpers');

const rolesOf = async (uid) => (await qAll(
  'SELECT r.name FROM user_roles ur JOIN roles r ON r.id=ur.role_id WHERE ur.user_id=$1 ORDER BY r.name', [uid]))
  .map((x) => x.name);

describe('Authorization', () => {
  sec({ id: 'T06', category: 'Authorization', role: 'Student (sv001)', pre: 'SV001 has grade 8.50 in IS301',
    action: 'GET /students/<own id>/grades', expected: 'Allowed (HTTP 200, own grades shown)' }, async (ev) => {
    const c = await asUser('sv001');
    const r = await c.get(`/students/${await ids.student('SV001')}/grades`);
    ev.actual = `HTTP ${r.status}; IS301 8.50 shown: ${r.text.includes('8.50')}`;
    assert.equal(r.status, 200);
    assert.ok(r.text.includes('IS301') && r.text.includes('8.50'));
  });

  sec({ id: 'T07', category: 'Authorization', role: 'Student (sv001)', pre: 'sv001 logged in; SV002 belongs to another user',
    action: 'Change id in URL: GET /students/<SV002 id> and /students/<SV002 id>/grades (IDOR)',
    expected: 'Rejected (HTTP 403), no data of SV002 returned, attempt logged' }, async (ev) => {
    const c = await asUser('sv001');
    const other = await ids.student('SV002');
    const r1 = await c.get(`/students/${other}`);
    const r2 = await c.get(`/students/${other}/grades`);
    const a = await lastAudit('RECORD_ACCESS_DENIED');
    const leaked = (r1.text + r2.text).includes('Tran Thi Binh');
    ev.actual = `profile HTTP ${r1.status}; grades HTTP ${r2.status}; leaked name: ${leaked}`;
    ev.add(fmtAudit(a));
    assert.equal(r1.status, 403);
    assert.equal(r2.status, 403);
    assert.ok(!leaked);
    assert.equal(a.actor_username, 'sv001');
  });

  sec({ id: 'T08', category: 'Authorization', role: 'Student (sv001)', pre: 'sv001 enrolled in IS301 with 8.50',
    action: 'Direct POST /courses/<IS301>/grades {enrollment_id: own, score: 10}',
    expected: 'Rejected (403); grade unchanged' }, async (ev) => {
    const c = await asUser('sv001');
    const eid = await ids.enrollment('SV001', 'IS301');
    const cid = await ids.course('IS301');
    const before = await ids.score(eid);
    const r = await c.post(`/courses/${cid}/grades`, { enrollment_id: eid, score: '10' });
    const after = await ids.score(eid);
    ev.actual = `HTTP ${r.status}; score before=${before} after=${after}`;
    ev.add(fmtAudit(await lastAudit('GRADE_MODIFY_DENIED')));
    assert.equal(r.status, 403);
    assert.equal(before, after);
  });

  sec({ id: 'T09', category: 'Authorization', role: 'Lecturer (lec.nguyen)', pre: 'lec.nguyen assigned to IS301',
    action: 'GET /courses/<IS301 id>', expected: 'Allowed (roster with enrolled students)' }, async (ev) => {
    const c = await asUser('lec.nguyen');
    const r = await c.get(`/courses/${await ids.course('IS301')}`);
    const ok = r.text.includes('SV001') && r.text.includes('SV002');
    ev.actual = `HTTP ${r.status}; roster contains SV001, SV002: ${ok}`;
    assert.equal(r.status, 200);
    assert.ok(ok);
  });

  sec({ id: 'T10', category: 'Authorization', role: 'Lecturer (lec.nguyen)', pre: 'SV002 in IS301 has 6.50',
    action: 'POST /courses/<IS301>/grades {enrollment SV002, score 7.25}',
    expected: 'Allowed; grade = 7.25; GRADE_UPDATE logged' }, async (ev) => {
    const c = await asUser('lec.nguyen');
    const eid = await ids.enrollment('SV002', 'IS301');
    const cid = await ids.course('IS301');
    const before = await ids.score(eid);
    const r = await c.post(`/courses/${cid}/grades`, { enrollment_id: eid, score: '7.25' });
    const after = await ids.score(eid);
    const a = await lastAudit('GRADE_UPDATE');
    ev.actual = `HTTP ${r.status}; score ${before} -> ${after}; audit result=${a.result}`;
    ev.add(fmtAudit(a));
    assert.equal(r.status, 302);
    assert.equal(after, '7.25');
    assert.equal(a.actor_username, 'lec.nguyen');
    assert.equal(a.target, `course:${cid}/enrollment:${eid}`);
  });

  sec({ id: 'T11', category: 'Authorization', role: 'Lecturer (lec.nguyen)', pre: 'lec.nguyen NOT assigned to DB201; SV003 has 9.00',
    action: 'POST /courses/<DB201>/grades {enrollment SV003, score 2}',
    expected: 'Rejected (403) and grade unchanged; denial logged' }, async (ev) => {
    const c = await asUser('lec.nguyen');
    const eid = await ids.enrollment('SV003', 'DB201');
    const cid = await ids.course('DB201');
    const before = await ids.score(eid);
    const r = await c.post(`/courses/${cid}/grades`, { enrollment_id: eid, score: '2' });
    const after = await ids.score(eid);
    const a = await lastAudit('GRADE_MODIFY_DENIED');
    ev.actual = `HTTP ${r.status}; score before=${before} after=${after}`;
    ev.add(fmtAudit(a));
    assert.equal(r.status, 403);
    assert.equal(before, '9.00');
    assert.equal(after, '9.00');
    assert.equal(a.details.reason, 'course_not_assigned');
  });

  sec({ id: 'T12', category: 'Authorization', role: 'Registrar', pre: 'SV003 not enrolled in IS301',
    action: 'POST /enrollments {student SV003, course IS301}', expected: 'Allowed; enrollment created and logged' }, async (ev) => {
    const c = await asUser('registrar');
    const r = await c.post('/enrollments', { student_id: await ids.student('SV003'), course_id: await ids.course('IS301') });
    const eid = await ids.enrollment('SV003', 'IS301');
    ev.actual = `HTTP ${r.status}; enrollment id ${eid} created`;
    ev.add(fmtAudit(await lastAudit('ENROLLMENT_CREATE')));
    assert.equal(r.status, 302);
    assert.ok(eid);
  });

  sec({ id: 'T13', category: 'Authorization', role: 'Registrar', pre: 'SV001 in DB201 has 7.00',
    action: 'POST /courses/<DB201>/grades {enrollment SV001, score 10}', expected: 'Rejected (403); grade unchanged' }, async (ev) => {
    const c = await asUser('registrar');
    const eid = await ids.enrollment('SV001', 'DB201');
    const cid = await ids.course('DB201');
    const before = await ids.score(eid);
    const r = await c.post(`/courses/${cid}/grades`, { enrollment_id: eid, score: '10' });
    const after = await ids.score(eid);
    const view = await c.get(`/students/${await ids.student('SV001')}/grades`);
    ev.actual = `modify HTTP ${r.status}; score before=${before} after=${after}; registrar can still VIEW grades: HTTP ${view.status}`;
    assert.equal(r.status, 403);
    assert.equal(before, after);
    assert.equal(view.status, 200);
  });

  sec({ id: 'T14', category: 'Authorization', role: 'Security Auditor', pre: 'Audit log has entries',
    action: 'GET /audit and GET /acl', expected: 'Allowed (HTTP 200)' }, async (ev) => {
    const c = await asUser('auditor');
    const r = await c.get('/audit');
    const acl = await c.get('/acl');
    ev.actual = `/audit HTTP ${r.status} (${(r.text.match(/<tr class=/g) || []).length} rows shown); /acl HTTP ${acl.status}`;
    assert.equal(r.status, 200);
    assert.ok(r.text.includes('LOGIN_SUCCESS'));
    assert.equal(acl.status, 200);
  });

  sec({ id: 'T15', category: 'Authorization', role: 'Security Auditor', pre: 'SV001 record exists',
    action: "POST /students/<SV001>/edit {full_name: 'Hacked'}; POST /enrollments",
    expected: 'Rejected (403); record unchanged' }, async (ev) => {
    const c = await asUser('auditor');
    const sid = await ids.student('SV001');
    const r = await c.post(`/students/${sid}/edit`, { full_name: 'Hacked', email: '', phone: '', address: '' });
    const r2 = await c.post('/enrollments', { student_id: sid, course_id: await ids.course('SE202') });
    const { full_name: name } = await q1('SELECT full_name FROM students WHERE id=$1', [sid]);
    ev.actual = `edit HTTP ${r.status}; enroll HTTP ${r2.status}; name now '${name}'`;
    ev.add(fmtAudit(await lastAudit('RECORD_MODIFY_DENIED')));
    assert.equal(r.status, 403);
    assert.equal(r2.status, 403);
    assert.equal(name, 'Nguyen Van An');
  });

  sec({ id: 'T16', category: 'Authorization', role: 'System Administrator', pre: "User 'newstaff' has no role",
    action: 'POST /admin/users/<newstaff>/roles {role: REGISTRAR, action: assign}',
    expected: 'Allowed; role assigned; ROLE_ASSIGN logged' }, async (ev) => {
    const c = await asUser('admin');
    const uid = await ids.user('newstaff');
    const r = await c.post(`/admin/users/${uid}/roles`, { role: 'REGISTRAR', action: 'assign' });
    const roles = await rolesOf(uid);
    const a = await lastAudit('ROLE_ASSIGN');
    ev.actual = `HTTP ${r.status}; newstaff roles=[${roles}]`;
    ev.add(fmtAudit(a));
    assert.equal(r.status, 302);
    assert.deepEqual(roles, ['REGISTRAR']);
    assert.equal(a.target, 'user:newstaff/role:REGISTRAR');
    assert.equal(a.actor_username, 'admin');
  });

  sec({ id: 'T17', category: 'Authorization', role: 'System Administrator (no other role)', pre: 'admin has only ADMIN role',
    action: 'GET /students/<SV001>/grades, /students/<SV001>, /courses/<IS301>',
    expected: 'Rejected (403) - no automatic access to academic records' }, async (ev) => {
    const c = await asUser('admin');
    const sid = await ids.student('SV001');
    const codes = [];
    for (const u of [`/students/${sid}/grades`, `/students/${sid}`, `/courses/${await ids.course('IS301')}`]) {
      codes.push((await c.get(u)).status);
    }
    ev.actual = `HTTP codes [${codes}]`;
    assert.deepEqual(codes, [403, 403, 403]);
  });

  sec({ id: 'T25', category: 'Authorization', role: 'Lecturer (lec.nguyen)', pre: 'lec.nguyen assigned to IS301 but not DB201',
    action: 'POST /courses/<IS301>/grades with enrollment_id of SV003 in DB201 (parameter tampering)',
    expected: 'Rejected (403); DB201 grade unchanged' }, async (ev) => {
    const c = await asUser('lec.nguyen');
    const eid = await ids.enrollment('SV003', 'DB201');
    const before = await ids.score(eid);
    const r = await c.post(`/courses/${await ids.course('IS301')}/grades`, { enrollment_id: eid, score: '0' });
    const after = await ids.score(eid);
    const a = await lastAudit('GRADE_MODIFY_DENIED');
    ev.actual = `HTTP ${r.status}; score before=${before} after=${after}; reason=${a.details.reason}`;
    assert.equal(r.status, 403);
    assert.equal(before, after);
    assert.equal(a.details.reason, 'enrollment_not_in_course');
  });

  sec({ id: 'T26', category: 'Authorization', role: 'System Administrator', pre: 'lec.tran holds LECTURER',
    action: 'Assign REGISTRAR to lec.tran (SoD conflict); admin changes own roles',
    expected: 'Both rejected (403) and logged as *_DENIED' }, async (ev) => {
    const c = await asUser('admin');
    const r1 = await c.post(`/admin/users/${await ids.user('lec.tran')}/roles`, { role: 'REGISTRAR', action: 'assign' });
    const a1 = await lastAudit('ROLE_ASSIGN_DENIED');
    const r2 = await c.post(`/admin/users/${await ids.user('admin')}/roles`, { role: 'AUDITOR', action: 'assign' });
    const a2 = await lastAudit('ROLE_ASSIGN_DENIED');
    const roles = await rolesOf(await ids.user('lec.tran'));
    ev.actual = `conflict HTTP ${r1.status} (${a1.details.reason}); self-assign HTTP ${r2.status} (${a2.details.reason}); lec.tran roles=[${roles}]`;
    assert.equal(r1.status, 403);
    assert.equal(r2.status, 403);
    assert.deepEqual(roles, ['LECTURER']);
    assert.equal(a1.details.reason, 'separation_of_duties');
    assert.equal(a2.details.reason, 'cannot_change_own_roles');
  });

  sec({ id: 'T27', category: 'Authorization', role: 'Student + Lecturer (ta.khoa, multi-role)',
    pre: 'ta.khoa teaches SE202 and is enrolled in SE202 and IS301',
    action: 'View own grades; view SE202 roster; POST grade for OWN SE202 enrollment',
    expected: 'Union of role permissions (views allowed) but self-grading rejected (403)' }, async (ev) => {
    const c = await asUser('ta.khoa');
    const own = (await c.get(`/students/${await ids.student('SV005')}/grades`)).status;
    const roster = (await c.get(`/courses/${await ids.course('SE202')}`)).status;
    const eid = await ids.enrollment('SV005', 'SE202');
    const r = await c.post(`/courses/${await ids.course('SE202')}/grades`, { enrollment_id: eid, score: '10' });
    const a = await lastAudit('GRADE_MODIFY_DENIED');
    const score = await ids.score(eid);
    ev.actual = `own grades HTTP ${own}; SE202 roster HTTP ${roster}; self-grade HTTP ${r.status}, score=${score}`;
    ev.add(fmtAudit(a));
    assert.equal(own, 200);
    assert.equal(roster, 200);
    assert.equal(r.status, 403);
    assert.equal(score, null);
    assert.equal(a.details.reason, 'self_grading');
  });

  sec({ id: 'T28', category: 'Authorization', role: 'Student (sv002)', pre: 'sv002 owns SV002',
    action: 'POST /students/<own>/contact with extra fields student_code=HACK1, full_name=Admin',
    expected: 'Only email/phone/address updated (no mass assignment)' }, async (ev) => {
    const c = await asUser('sv002');
    const sid = await ids.student('SV002');
    const r = await c.post(`/students/${sid}/contact`, {
      email: 'binh.new@student.uni.edu', phone: '0911222333', address: '1 New Street',
      student_code: 'HACK1', full_name: 'Admin',
    });
    const row = await q1('SELECT student_code, full_name, email FROM students WHERE id=$1', [sid]);
    ev.actual = `HTTP ${r.status}; code=${row.student_code} name=${row.full_name} email=${row.email}`;
    assert.equal(r.status, 302);
    assert.equal(row.student_code, 'SV002');
    assert.equal(row.full_name, 'Tran Thi Binh');
    assert.equal(row.email, 'binh.new@student.uni.edu');
  });

  sec({ id: 'T29', category: 'Authorization', role: 'Anonymous (not logged in)', pre: 'No session cookie',
    action: 'GET /students/1/grades, /audit, /admin/users; POST /enrollments',
    expected: 'Redirected to /login; no data returned; nothing created' }, async (ev) => {
    const c = client();
    const n0 = (await q1('SELECT count(*)::int AS n FROM enrollments')).n;
    const rs = [];
    for (const u of ['/students/1/grades', '/audit', '/admin/users']) rs.push(await c.get(u));
    const p = await c.post('/enrollments', { student_id: 1, course_id: 3 }, { csrf: false });
    const n1 = (await q1('SELECT count(*)::int AS n FROM enrollments')).n;
    ev.actual = `codes [${rs.map((r) => r.status)}] + POST ${p.status}; enrollments ${n0}->${n1}`;
    for (const r of [...rs, p]) {
      assert.equal(r.status, 302);
      assert.ok(r.headers.location.endsWith('/login'));
    }
    assert.equal(n0, n1);
  });

  sec({ id: 'T30', category: 'Authorization', role: 'Lecturer (lec.tran)', pre: 'lec.tran teaches DB201 only; SV002 not in DB201',
    action: 'GET /students/<SV002> and /students/<SV002>/grades',
    expected: 'Rejected (403) - lecturers see only students of their courses' }, async (ev) => {
    const c = await asUser('lec.tran');
    const sid = await ids.student('SV002');
    const codes = [(await c.get(`/students/${sid}`)).status, (await c.get(`/students/${sid}/grades`)).status];
    const ok = await c.get(`/students/${await ids.student('SV003')}/grades`);
    ev.actual = `SV002 codes [${codes}]; own-course student SV003 grades HTTP ${ok.status} (only DB201 shown: ${!ok.text.includes('SE202')})`;
    assert.deepEqual(codes, [403, 403]);
    assert.equal(ok.status, 200);
    assert.ok(ok.text.includes('DB201'));
    assert.ok(!ok.text.includes('SE202'));
  });
});
