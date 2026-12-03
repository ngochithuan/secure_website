'use strict';
/**
 * Academic records: student profiles, courses, rosters, enrollment, grades.
 *
 * Every route checks (1) the role permission and (2) the record-level scope
 * (ownership or course assignment) on the SERVER, whatever the UI shows.
 */
const express = require('express');
const v = require('../lib/validation');
const { logEvent } = require('../lib/audit');
const {
  HttpError, canViewStudent, deny, gradeFilterFor, hasPerm, isAssignedLecturer,
  loginRequired, ownStudentId, requirePerm,
} = require('../lib/authz');

const router = express.Router();

/** Path ids must be 1-9 digits; anything else is simply "not found". */
function idParam(req, name) {
  const raw = req.params[name];
  if (!/^\d{1,9}$/.test(raw) || Number(raw) === 0) throw new HttpError(404);
  return Number(raw);
}

/** Run validators; convert ValidationError into HTTP 400. */
function validated(fn) {
  try {
    return fn();
  } catch (e) {
    if (e instanceof v.ValidationError) throw new HttpError(400, e.message);
    throw e;
  }
}

const isUniqueViolation = (e) => e && e.code === '23505';

async function studentOr404(req, studentId) {
  const s = await req.db.one(
    `SELECT s.*, u.username FROM students s LEFT JOIN users u ON u.id = s.user_id
      WHERE s.id = $1`, [studentId]);
  if (!s) throw new HttpError(404);
  return s;
}

// ------------------------------------------------------------------ students
router.get('/me', requirePerm('profile:read_own'), async (req, res) => {
  const sid = await ownStudentId(req);
  if (sid === null) throw new HttpError(404);
  res.redirect(`/students/${sid}`);
});

router.get('/students', requirePerm('student:read_all'), async (req, res) => {
  const q = validated(() => v.searchTerm(req.query));
  const like = `%${q.replace(/\\/g, '\\\\').replace(/%/g, '\\%').replace(/_/g, '\\_')}%`;
  const rows = await req.db.query(
    `SELECT s.id, s.student_code, s.full_name, s.email, u.username
       FROM students s LEFT JOIN users u ON u.id = s.user_id
      WHERE s.full_name ILIKE $1 OR s.student_code ILIKE $1
      ORDER BY s.student_code LIMIT 200`, [like]);
  res.render('students', { rows, q });
});

function studentFormValues(body) {
  return {
    full_name: v.text(body, 'full_name', 100),
    date_of_birth: v.dateValue(body, 'date_of_birth'),
    email: v.email(body),
    phone: v.phone(body),
    address: v.text(body, 'address', 200, false),
  };
}

router.get('/students/new', requirePerm('student:create', 'RECORD_MODIFY_DENIED'), (req, res) => {
  res.render('student_form', { s: null });
});

router.post('/students/new', requirePerm('student:create', 'RECORD_MODIFY_DENIED'), async (req, res) => {
  const body = req.body || {};
  const { vals, code, linkUser } = validated(() => ({
    vals: studentFormValues(body),
    code: v.studentCode(body),
    linkUser: typeof body.username === 'string' && body.username.trim() ? v.username(body) : null,
  }));
  let userId = null;
  if (linkUser) {
    const u = await req.db.one('SELECT id FROM users WHERE username = $1', [linkUser]);
    if (!u) throw new HttpError(400, 'Linked username does not exist');
    userId = u.id;
  }
  let row;
  try {
    row = await req.db.one(
      `INSERT INTO students (user_id, student_code, full_name, date_of_birth, email, phone, address)
       VALUES ($1, $2, $3, $4, $5, $6, $7) RETURNING id`,
      [userId, code, vals.full_name, vals.date_of_birth, vals.email, vals.phone, vals.address]);
  } catch (e) {
    if (isUniqueViolation(e)) throw new HttpError(400, 'Student code or linked user already in use');
    throw e;
  }
  await logEvent(req, 'STUDENT_CREATE', 'SUCCESS', `student:${row.id}`, { code });
  await req.db.commit();
  res.flash('Student record created.');
  res.redirect(`/students/${row.id}`);
});

router.get('/students/:id', loginRequired, async (req, res) => {
  const studentId = idParam(req, 'id');
  // Authorization is checked BEFORE looking the record up: a 403 does not
  // reveal whether the id exists.
  if (!(await canViewStudent(req, studentId))) {
    await deny(req, 'RECORD_ACCESS_DENIED', `student:${studentId}`);
  }
  const s = await studentOr404(req, studentId);
  let enrollments = await req.db.query(
    `SELECT e.id, c.id AS course_id, c.code, c.title, c.credits, e.enrolled_at
       FROM enrollments e JOIN courses c ON c.id = e.course_id
      WHERE e.student_id = $1 ORDER BY c.code`, [studentId]);
  const own = (await ownStudentId(req)) === studentId;
  // Lecturers only see enrollments in their own courses.
  if (!(hasPerm(req, 'student:read_all') || own)) {
    const allowed = new Set((await req.db.query(
      'SELECT course_id FROM course_assignments WHERE lecturer_user_id = $1', [req.user.id]))
      .map((r) => r.course_id));
    enrollments = enrollments.filter((e) => allowed.has(e.course_id));
  }
  res.render('student', {
    s, enrollments,
    isOwner: own && hasPerm(req, 'profile:update_own_contact'),
    canSeeGrades: (await gradeFilterFor(req, studentId)) !== null,
  });
});

router.get('/students/:id/grades', loginRequired, async (req, res) => {
  const studentId = idParam(req, 'id');
  const scope = await gradeFilterFor(req, studentId);
  if (scope === null) await deny(req, 'RECORD_ACCESS_DENIED', `student:${studentId}/grades`);
  const s = await studentOr404(req, studentId);
  let rows = await req.db.query(
    `SELECT c.id AS course_id, c.code, c.title, c.credits, gr.score, gr.updated_at
       FROM enrollments e JOIN courses c ON c.id = e.course_id
       LEFT JOIN grades gr ON gr.enrollment_id = e.id
      WHERE e.student_id = $1 ORDER BY c.code`, [studentId]);
  if (scope !== 'all') rows = rows.filter((r) => scope.has(r.course_id));
  res.render('grades', { s, rows });
});

/**
 * A student updates OWN contact info. Only email/phone/address are read
 * from the form (prevents mass assignment of student_code, name, ...).
 */
router.post('/students/:id/contact', loginRequired, async (req, res) => {
  const studentId = idParam(req, 'id');
  if (!(hasPerm(req, 'profile:update_own_contact') && (await ownStudentId(req)) === studentId)) {
    await deny(req, 'RECORD_MODIFY_DENIED', `student:${studentId}`);
  }
  const body = req.body || {};
  const vals = validated(() => ({
    email: v.email(body), phone: v.phone(body), address: v.text(body, 'address', 200, false),
  }));
  await req.db.query(
    `UPDATE students SET email = $1, phone = $2, address = $3, updated_at = now()
      WHERE id = $4`, [vals.email, vals.phone, vals.address, studentId]);
  await logEvent(req, 'CONTACT_UPDATE', 'SUCCESS', `student:${studentId}`, { fields: 'email,phone,address' });
  await req.db.commit();
  res.flash('Contact information updated.');
  res.redirect(`/students/${studentId}`);
});

router.get('/students/:id/edit', requirePerm('student:update', 'RECORD_MODIFY_DENIED'), async (req, res) => {
  res.render('student_form', { s: await studentOr404(req, idParam(req, 'id')) });
});

router.post('/students/:id/edit', requirePerm('student:update', 'RECORD_MODIFY_DENIED'), async (req, res) => {
  const studentId = idParam(req, 'id');
  await studentOr404(req, studentId);
  const vals = validated(() => studentFormValues(req.body || {}));
  await req.db.query(
    `UPDATE students SET full_name = $1, date_of_birth = $2, email = $3, phone = $4, address = $5,
            updated_at = now() WHERE id = $6`,
    [vals.full_name, vals.date_of_birth, vals.email, vals.phone, vals.address, studentId]);
  await logEvent(req, 'STUDENT_UPDATE', 'SUCCESS', `student:${studentId}`);
  await req.db.commit();
  res.flash('Student record updated.');
  res.redirect(`/students/${studentId}`);
});

// ------------------------------------------------------------------- courses
router.get('/courses', requirePerm(['course:read_all', 'course:read_assigned']), async (req, res) => {
  const rows = hasPerm(req, 'course:read_all')
    ? await req.db.query('SELECT * FROM courses ORDER BY code')
    : await req.db.query(
      `SELECT c.* FROM courses c JOIN course_assignments ca ON ca.course_id = c.id
        WHERE ca.lecturer_user_id = $1 ORDER BY c.code`, [req.user.id]);
  res.render('courses', { rows });
});

router.get('/courses/:id', requirePerm(['course:read_all', 'roster:read_assigned']), async (req, res) => {
  const courseId = idParam(req, 'id');
  const assigned = await isAssignedLecturer(req, courseId);
  if (!(hasPerm(req, 'course:read_all') || (hasPerm(req, 'roster:read_assigned') && assigned))) {
    await deny(req, 'RECORD_ACCESS_DENIED', `course:${courseId}/roster`);
  }
  const course = await req.db.one('SELECT * FROM courses WHERE id = $1', [courseId]);
  if (!course) throw new HttpError(404);
  const roster = await req.db.query(
    `SELECT e.id AS enrollment_id, s.id AS student_id, s.student_code, s.full_name,
            s.user_id, gr.score, gr.updated_at
       FROM enrollments e JOIN students s ON s.id = e.student_id
       LEFT JOIN grades gr ON gr.enrollment_id = e.id
      WHERE e.course_id = $1 ORDER BY s.student_code`, [courseId]);
  const students = hasPerm(req, 'enrollment:manage')
    ? await req.db.query('SELECT id, student_code, full_name FROM students ORDER BY student_code') : [];
  const lecturers = await req.db.query(
    `SELECT u.full_name FROM course_assignments ca JOIN users u ON u.id = ca.lecturer_user_id
      WHERE ca.course_id = $1 ORDER BY u.full_name`, [courseId]);
  res.render('course', {
    course, roster, students,
    lecturers: lecturers.map((l) => l.full_name).join(', '),
    showGrades: hasPerm(req, 'grade:read_all') || (hasPerm(req, 'grade:read_assigned') && assigned),
    canGrade: hasPerm(req, 'grade:write_assigned') && assigned,
  });
});

// -------------------------------------------------------------------- grades
/**
 * Create or update a grade. Allowed ONLY for a lecturer assigned to the
 * course, for an enrollment of that course, and never for the lecturer's
 * own enrollment. Every rejection is audit-logged.
 */
router.post('/courses/:id/grades', loginRequired, async (req, res) => {
  const courseId = idParam(req, 'id');
  const body = req.body || {};
  const rawEnr = typeof body.enrollment_id === 'string' ? body.enrollment_id : '';
  const target = `course:${courseId}/enrollment:${rawEnr.slice(0, 12)}`;
  if (!hasPerm(req, 'grade:write_assigned')) {
    await deny(req, 'GRADE_MODIFY_DENIED', target,
      { reason: 'no_grade_permission', roles: req.roles.join(',') || 'none' });
  }
  if (!(await isAssignedLecturer(req, courseId))) {
    await deny(req, 'GRADE_MODIFY_DENIED', target, { reason: 'course_not_assigned' });
  }
  const enrollmentId = validated(() => v.intId(rawEnr, 'enrollment_id'));
  const enr = await req.db.one(
    `SELECT e.id, e.course_id, s.user_id AS student_user_id, gr.score AS old_score
       FROM enrollments e JOIN students s ON s.id = e.student_id
       LEFT JOIN grades gr ON gr.enrollment_id = e.id
      WHERE e.id = $1`, [enrollmentId]);
  if (!enr || enr.course_id !== courseId) {
    await deny(req, 'GRADE_MODIFY_DENIED', target, { reason: 'enrollment_not_in_course' });
  }
  if (enr.student_user_id === req.user.id) {
    await deny(req, 'GRADE_MODIFY_DENIED', target, { reason: 'self_grading' });
  }
  const score = validated(() => v.score(body));

  await req.db.query(
    `INSERT INTO grades (enrollment_id, score, updated_by, updated_at)
     VALUES ($1, $2, $3, now())
     ON CONFLICT (enrollment_id) DO UPDATE
        SET score = EXCLUDED.score, updated_by = EXCLUDED.updated_by, updated_at = now()`,
    [enrollmentId, score, req.user.id]);
  const after = await req.db.one('SELECT score FROM grades WHERE enrollment_id = $1', [enrollmentId]);
  await logEvent(req, enr.old_score === null ? 'GRADE_CREATE' : 'GRADE_UPDATE', 'SUCCESS',
    `course:${courseId}/enrollment:${enrollmentId}`, { old_score: enr.old_score, new_score: after.score });
  await req.db.commit();
  res.flash('Grade saved.');
  res.redirect(`/courses/${courseId}`);
});

// ---------------------------------------------------------------- enrollment
router.post('/enrollments', requirePerm('enrollment:manage', 'RECORD_MODIFY_DENIED'), async (req, res) => {
  const body = req.body || {};
  const { studentId, courseId } = validated(() => ({
    studentId: v.intId(body.student_id, 'student_id'),
    courseId: v.intId(body.course_id, 'course_id'),
  }));
  if (!(await req.db.one('SELECT 1 FROM students WHERE id = $1', [studentId]))
      || !(await req.db.one('SELECT 1 FROM courses WHERE id = $1', [courseId]))) {
    throw new HttpError(404);
  }
  let row;
  try {
    row = await req.db.one(
      `INSERT INTO enrollments (student_id, course_id, enrolled_by)
       VALUES ($1, $2, $3) RETURNING id`, [studentId, courseId, req.user.id]);
  } catch (e) {
    if (isUniqueViolation(e)) throw new HttpError(400, 'Student is already enrolled in this course');
    throw e;
  }
  await logEvent(req, 'ENROLLMENT_CREATE', 'SUCCESS', `enrollment:${row.id}`,
    { student_id: studentId, course_id: courseId });
  await req.db.commit();
  res.flash('Enrollment created.');
  res.redirect(`/courses/${courseId}`);
});

router.post('/enrollments/:id/delete', requirePerm('enrollment:manage', 'RECORD_MODIFY_DENIED'), async (req, res) => {
  const enrollmentId = idParam(req, 'id');
  const enr = await req.db.one(
    `SELECT e.*, gr.score FROM enrollments e
       LEFT JOIN grades gr ON gr.enrollment_id = e.id WHERE e.id = $1`, [enrollmentId]);
  if (!enr) throw new HttpError(404);
  if (enr.score !== null) throw new HttpError(400, 'Cannot remove an enrollment that already has a grade');
  await req.db.query('DELETE FROM enrollments WHERE id = $1', [enrollmentId]);
  await logEvent(req, 'ENROLLMENT_DELETE', 'SUCCESS', `enrollment:${enrollmentId}`,
    { student_id: enr.student_id, course_id: enr.course_id });
  await req.db.commit();
  res.flash('Enrollment removed.');
  res.redirect(`/courses/${enr.course_id}`);
});

module.exports = router;
