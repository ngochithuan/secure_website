'use strict';
const express = require('express');
const { loginRequired, ownStudentId } = require('../lib/authz');

const router = express.Router();

router.get('/', loginRequired, async (req, res) => {
  res.render('dashboard', { ownStudentId: await ownStudentId(req), hasAnyPerm: req.perms.size > 0 });
});

module.exports = router;
