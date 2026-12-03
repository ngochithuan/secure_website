'use strict';
/**
 * System Administrator: user accounts and role assignment ONLY.
 * The ADMIN role has no academic-record permission (see role_permissions).
 */
const express = require('express');
const security = require('../lib/security');
const v = require('../lib/validation');
const { logEvent } = require('../lib/audit');
const { HttpError, deny, requirePerm } = require('../lib/authz');

const router = express.Router();

function idParam(req) {
  if (!/^\d{1,9}$/.test(req.params.id)) throw new HttpError(404);
  return Number(req.params.id);
}

function validated(fn) {
  try {
    return fn();
  } catch (e) {
    if (e instanceof v.ValidationError) throw new HttpError(400, e.message);
    throw e;
  }
}

router.get('/users', requirePerm(['user:manage', 'role:assign']), async (req, res) => {
  const rows = await req.db.query(
    `SELECT u.id, u.username, u.full_name, u.is_active, u.created_at,
            (u.locked_until IS NOT NULL AND u.locked_until > now()) AS locked,
            COALESCE(string_agg(r.name, ',' ORDER BY r.name), '') AS roles
       FROM users u LEFT JOIN user_roles ur ON ur.user_id = u.id
       LEFT JOIN roles r ON r.id = ur.role_id
      GROUP BY u.id ORDER BY u.username`);
  for (const r of rows) r.roleList = r.roles ? r.roles.split(',') : [];
  res.render('users', { rows, allRoles: v.ROLE_NAMES });
});

router.post('/users/new', requirePerm('user:manage'), async (req, res) => {
  const body = req.body || {};
  const { username, fullName, password } = validated(() => ({
    username: v.username(body), fullName: v.text(body, 'full_name', 100), password: v.password(body),
  }));
  let row;
  try {
    row = await req.db.one(
      `INSERT INTO users (username, password_hash, full_name, created_by)
       VALUES ($1, $2, $3, $4) RETURNING id`,
      [username, await security.hashPassword(password), fullName, req.user.id]);
  } catch (e) {
    if (e && e.code === '23505') throw new HttpError(400, 'Username already exists');
    throw e;
  }
  await logEvent(req, 'USER_CREATE', 'SUCCESS', `user:${username}`, { user_id: row.id });
  await req.db.commit();
  res.flash(`User ${username} created (no roles yet).`);
  res.redirect('/admin/users');
});

router.post('/users/:id/status', requirePerm('user:manage'), async (req, res) => {
  const userId = idParam(req);
  const action = req.body && req.body.action;
  if (action !== 'disable' && action !== 'enable') throw new HttpError(400, 'Invalid action');
  const target = await req.db.one('SELECT id, username FROM users WHERE id = $1', [userId]);
  if (!target) throw new HttpError(404);
  if (userId === req.user.id) {
    await deny(req, 'USER_STATUS_DENIED', `user:${target.username}`, { reason: 'cannot_change_own_status' });
  }
  await req.db.query('UPDATE users SET is_active = $1 WHERE id = $2', [action === 'enable', userId]);
  if (action === 'disable') await security.revokeAllSessions(req.db, userId); // kick out active sessions
  await logEvent(req, action === 'disable' ? 'USER_DISABLE' : 'USER_ENABLE', 'SUCCESS', `user:${target.username}`);
  await req.db.commit();
  res.flash(`User ${target.username} ${action}d.`);
  res.redirect('/admin/users');
});

router.post('/users/:id/roles', requirePerm('role:assign'), async (req, res) => {
  const userId = idParam(req);
  const body = req.body || {};
  const role = validated(() => v.roleName(body));
  const { action } = body;
  if (action !== 'assign' && action !== 'remove') throw new HttpError(400, 'Invalid action');
  const target = await req.db.one('SELECT id, username FROM users WHERE id = $1', [userId]);
  if (!target) throw new HttpError(404);
  const tgt = `user:${target.username}/role:${role}`;
  const event = action === 'assign' ? 'ROLE_ASSIGN' : 'ROLE_REMOVE';

  if (userId === req.user.id) {
    await deny(req, `${event}_DENIED`, tgt, { reason: 'cannot_change_own_roles' });
  }
  const roleRow = await req.db.one('SELECT id FROM roles WHERE name = $1', [role]);
  let n;
  if (action === 'assign') {
    const conflict = await req.db.one(
      `SELECT r.name FROM user_roles ur
         JOIN role_conflicts rc ON (rc.role_a = ur.role_id AND rc.role_b = $1)
                               OR (rc.role_b = ur.role_id AND rc.role_a = $1)
         JOIN roles r ON r.id = ur.role_id
        WHERE ur.user_id = $2 LIMIT 1`, [roleRow.id, userId]);
    if (conflict) {
      await deny(req, `${event}_DENIED`, tgt, { reason: 'separation_of_duties', conflicts_with: conflict.name });
    }
    n = await req.db.exec(
      `INSERT INTO user_roles (user_id, role_id, assigned_by) VALUES ($1, $2, $3)
       ON CONFLICT DO NOTHING`, [userId, roleRow.id, req.user.id]);
  } else {
    n = await req.db.exec('DELETE FROM user_roles WHERE user_id = $1 AND role_id = $2', [userId, roleRow.id]);
  }
  if (n) {
    await logEvent(req, event, 'SUCCESS', tgt);
    await req.db.commit();
    res.flash(`Role ${role} ${action === 'assign' ? 'assigned to' : 'removed from'} ${target.username}.`);
  } else {
    res.flash('No change.');
  }
  res.redirect('/admin/users');
});

module.exports = router;
