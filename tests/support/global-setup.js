'use strict';
/**
 * Mocha global fixtures: rebuild a fresh test database before the run (so
 * results are repeatable) and write the results report after it.
 */
const path = require('path');
const { execFileSync } = require('child_process');
const h = require('./helpers');

exports.mochaGlobalSetup = function () {
  execFileSync('bash', [path.join(h.ROOT, 'database', 'setup_db.sh'), h.TEST_DB], { stdio: ['ignore', 'ignore', 'inherit'] });
};

exports.mochaGlobalTeardown = async function () {
  h.writeResults();
  await h.closeDb();
  await h.closeApp();
};
