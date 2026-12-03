'use strict';
/**
 * Entry point:  npm start  ->  http://127.0.0.1:5000
 * For production run behind an HTTPS reverse proxy (nginx) with a process
 * manager (pm2 / systemd) and SESSION_COOKIE_SECURE=1.
 */
const { createApp } = require('./app');

const app = createApp();
const port = Number(process.env.PORT || 5000);
const host = process.env.HOST || '127.0.0.1';

const server = app.listen(port, host, () => {
  console.log(`University Records System listening on http://${host}:${port}`);
});

function shutdown() {
  server.close(() => app.close().finally(() => process.exit(0)));
}
process.on('SIGINT', shutdown);
process.on('SIGTERM', shutdown);
