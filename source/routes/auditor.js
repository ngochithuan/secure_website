'use strict';
/**
 * Security Auditor: read-only access to the audit log and ACL configuration.
 * This module deliberately has NO state-changing routes.
 */
const express = require('express');
const { verifyChain } = require('../lib/audit');
const { HttpError, requirePerm } = require('../lib/authz');

const router = express.Router();

router.get('/audit', requirePerm('audit:read'), async (req, res) => {
  const event = typeof req.query.event === 'string' ? req.query.event.trim() : '';
  const result = typeof req.query.result === 'string' ? req.query.result.trim() : '';
  if (event.length > 48 || !['', 'SUCCESS', 'FAILURE', 'DENIED'].includes(result)) {
    throw new HttpError(400, 'Invalid filter');
  }
  const rows = await req.db.query(
    `SELECT id, ts, actor_username, event_type, target, result, details, source_ip, entry_hash
       FROM audit_log
      WHERE ($1 = '' OR event_type = $1) AND ($2 = '' OR result = $2)
      ORDER BY id DESC LIMIT 300`, [event, result]);
  for (const r of rows) {
    r.detailText = Object.entries(r.details || {}).map(([k, val]) => `${k}=${val}`).join('; ');
  }
  const events = (await req.db.query('SELECT DISTINCT event_type FROM audit_log ORDER BY event_type'))
    .map((r) => r.event_type);
  const chain = req.query.verify === '1' ? await verifyChain(req.db) : null;
  res.render('audit', { rows, events, event, result, chain });
});

router.get('/acl', requirePerm('acl:read'), async (req, res) => {
  const matrix = await req.db.query(
    `SELECT r.name AS role, p.code AS perm, rp.scope
       FROM role_permissions rp JOIN roles r ON r.id = rp.role_id
       JOIN permissions p ON p.id = rp.permission_id ORDER BY r.id, p.id`);
  const conflicts = await req.db.query(
    `SELECT a.name AS role_a, b.name AS role_b, rc.reason FROM role_conflicts rc
       JOIN roles a ON a.id = rc.role_a JOIN roles b ON b.id = rc.role_b ORDER BY 1, 2`);
  const assignments = await req.db.query(
    `SELECT u.username, u.is_active, string_agg(r.name, ', ' ORDER BY r.name) AS roles
       FROM users u LEFT JOIN user_roles ur ON ur.user_id = u.id
       LEFT JOIN roles r ON r.id = ur.role_id GROUP BY u.id ORDER BY u.username`);
  res.render('acl', { matrix, conflicts, assignments });
});

module.exports = router;
