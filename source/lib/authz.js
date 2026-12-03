'use strict';
/**
 * Server-side authorization.
 *
 * Model: RBAC with an explicit allow-list (role_permissions) plus
 * record-level checks (ownership / course assignment). Default deny: if no
 * role of the user grants a permission, the request is refused. A user with
 * several roles gets the UNION of their permissions; static
 * separation-of-duties conflicts are prevented when roles are assigned.
 */
const { logAndCommit } = require('./audit');

class HttpError extends Error {
  constructor(status, message) {
    super(message || String(status));
    this.status = status;
    this.expose = status < 500;
  }
}

async function loadPermissions(db, userId) {
  const rows = await db.query(
    `SELECT DISTINCT r.name AS role, p.code AS perm
       FROM user_roles ur
       JOIN roles r ON r.id = ur.role_id
       LEFT JOIN role_permissions rp ON rp.role_id = r.id
       LEFT JOIN permissions p ON p.id = rp.permission_id
      WHERE ur.user_id = $1`, [userId]);
  const roles = [...new Set(rows.map((r) => r.role))].sort();
  const perms = new Set(rows.filter((r) => r.perm).map((r) => r.perm));
  return { roles, perms };
}

const hasPerm = (req, perm) => Boolean(req.perms && req.perms.has(perm));

/** Reject the request: roll back, write an audit record, throw 403. */
async function deny(req, eventType = 'ACCESS_DENIED', target = null, details = {}, status = 403) {
  const d = { method: req.method, path: req.path, ...details };
  await logAndCommit(req, eventType, 'DENIED', target, d);
  throw new HttpError(status);
}

function loginRequired(req, res, next) {
  if (!req.user) return res.redirect('/login');
  return next();
}

/** Allow the route only if the user holds AT LEAST ONE of `perms`. */
function requirePerm(perms, eventType = 'ACCESS_DENIED') {
  const list = Array.isArray(perms) ? perms : [perms];
  return async (req, res, next) => {
    if (!req.user) return res.redirect('/login');
    if (!list.some((p) => hasPerm(req, p))) {
      await deny(req, eventType, req.path, { required: list.join('|'), roles: req.roles.join(',') || 'none' });
    }
    return next();
  };
}

// ------------------------------------------------------------ record level
async function ownStudentId(req) {
  if (req._ownStudentId !== undefined) return req._ownStudentId;
  const row = await req.db.one('SELECT id FROM students WHERE user_id = $1', [req.user.id]);
  req._ownStudentId = row ? row.id : null;
  return req._ownStudentId;
}

async function isAssignedLecturer(req, courseId) {
  return Boolean(await req.db.one(
    'SELECT 1 FROM course_assignments WHERE course_id = $1 AND lecturer_user_id = $2',
    [courseId, req.user.id]));
}

async function lecturerTeachesStudent(req, studentId) {
  return Boolean(await req.db.one(
    `SELECT 1 FROM enrollments e
       JOIN course_assignments ca ON ca.course_id = e.course_id
      WHERE e.student_id = $1 AND ca.lecturer_user_id = $2 LIMIT 1`,
    [studentId, req.user.id]));
}

async function canViewStudent(req, studentId) {
  if (hasPerm(req, 'student:read_all')) return true;
  if (hasPerm(req, 'profile:read_own') && (await ownStudentId(req)) === studentId) return true;
  if (hasPerm(req, 'roster:read_assigned') && (await lecturerTeachesStudent(req, studentId))) return true;
  return false;
}

/**
 * Which of a student's grades may the current user read?
 * Returns 'all', a Set of course ids, or null (no access).
 */
async function gradeFilterFor(req, studentId) {
  if (hasPerm(req, 'grade:read_all')) return 'all';
  if (hasPerm(req, 'grade:read_own') && (await ownStudentId(req)) === studentId) return 'all';
  if (hasPerm(req, 'grade:read_assigned')) {
    const rows = await req.db.query(
      `SELECT e.course_id FROM enrollments e
         JOIN course_assignments ca ON ca.course_id = e.course_id
        WHERE e.student_id = $1 AND ca.lecturer_user_id = $2`, [studentId, req.user.id]);
    if (rows.length) return new Set(rows.map((r) => r.course_id));
  }
  return null;
}

module.exports = {
  HttpError, loadPermissions, hasPerm, deny, loginRequired, requirePerm,
  ownStudentId, isAssignedLecturer, lecturerTeachesStudent, canViewStudent, gradeFilterFor,
};
