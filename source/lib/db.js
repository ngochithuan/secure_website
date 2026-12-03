'use strict';
/**
 * Database access (node-postgres). Every query uses bound parameters
 * ($1, $2, ...); SQL text is never built from user input.
 *
 * Each HTTP request gets a RequestDb: a lazily-acquired pooled client with
 * an explicit transaction. Work is only persisted when the route calls
 * commit(); anything else is rolled back when the request ends.
 */
const { Pool } = require('pg');

function createPool(cfg) {
  return new Pool({
    host: cfg.DB_HOST,
    port: cfg.DB_PORT,
    database: cfg.DB_NAME,
    user: cfg.DB_APP_USER,
    password: cfg.DB_APP_PASSWORD,
    max: 10,
    application_name: 'unirecords-web',
    options: '-c search_path=uni -c statement_timeout=5000',
  });
}

class RequestDb {
  constructor(pool) {
    this.pool = pool;
    this.client = null;
    this.inTx = false;
  }

  async _client() {
    if (!this.client) this.client = await this.pool.connect();
    if (!this.inTx) {
      await this.client.query('BEGIN');
      this.inTx = true;
    }
    return this.client;
  }

  /** Return all rows. */
  async query(sql, params = []) {
    const c = await this._client();
    return (await c.query(sql, params)).rows;
  }

  /** Return the first row or null. */
  async one(sql, params = []) {
    const rows = await this.query(sql, params);
    return rows.length ? rows[0] : null;
  }

  /** Return the number of affected rows. */
  async exec(sql, params = []) {
    const c = await this._client();
    return (await c.query(sql, params)).rowCount;
  }

  async commit() {
    if (this.inTx) {
      await this.client.query('COMMIT');
      this.inTx = false;
    }
  }

  async rollback() {
    if (this.inTx) {
      await this.client.query('ROLLBACK');
      this.inTx = false;
    }
  }

  async release() {
    if (!this.client) return;
    const c = this.client;
    this.client = null;
    try {
      if (this.inTx) await c.query('ROLLBACK'); // discard anything not committed
      this.inTx = false;
      c.release();
    } catch (err) {
      c.release(err);
    }
  }
}

module.exports = { createPool, RequestDb };
