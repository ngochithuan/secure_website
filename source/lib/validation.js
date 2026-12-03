'use strict';
/**
 * Server-side input validation (allow-list style). HTML attributes in the
 * browser are only a convenience; every value is checked again here.
 * Non-string values (e.g. arrays from repeated parameters) are rejected.
 */
class ValidationError extends Error {}

const USERNAME_RE = /^[a-z0-9._-]{3,32}$/;
const STUDENT_CODE_RE = /^[A-Z0-9]{4,16}$/;
const EMAIL_RE = /^[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,180}\.[A-Za-z]{2,24}$/;
const PHONE_RE = /^\+?[0-9 ()-]{6,20}$/;
const SCORE_RE = /^\d{1,2}(\.\d{1,2})?$/;
const ROLE_NAMES = ['ADMIN', 'AUDITOR', 'LECTURER', 'REGISTRAR', 'STUDENT'];
// eslint-disable-next-line no-control-regex
const CONTROL_RE = /[\u0000-\u001f\u007f]/;

function str(src, name) {
  const v = src[name];
  if (v === undefined || v === null) return '';
  if (typeof v !== 'string') throw new ValidationError(`${name}: invalid value`);
  return v.trim();
}

function text(src, name, maxLen, required = true) {
  const v = str(src, name);
  if (required && !v) throw new ValidationError(`${name} is required`);
  if (v.length > maxLen) throw new ValidationError(`${name} must be at most ${maxLen} characters`);
  if (CONTROL_RE.test(v)) throw new ValidationError(`${name} contains control characters`);
  return v || null;
}

function pattern(src, name, re, msg, required = true) {
  const v = str(src, name);
  if (!v && !required) return null;
  if (!re.test(v)) throw new ValidationError(msg);
  return v;
}

const username = (src, name = 'username') =>
  pattern(src, name, USERNAME_RE, 'Username must be 3-32 chars: a-z 0-9 . _ -');
const studentCode = (src, name = 'student_code') =>
  pattern(src, name, STUDENT_CODE_RE, 'Student code must be 4-16 chars A-Z 0-9');
const email = (src, name = 'email', required = false) => {
  const v = pattern(src, name, EMAIL_RE, 'Invalid e-mail address', required);
  return v ? v.toLowerCase() : v;
};
const phone = (src, name = 'phone', required = false) =>
  pattern(src, name, PHONE_RE, 'Invalid phone number', required);

function password(src, name = 'password') {
  const v = src[name];
  if (typeof v !== 'string' || v.length < 12 || v.length > 128) {
    throw new ValidationError('Password must be 12-128 characters');
  }
  const classes = [/[a-z]/, /[A-Z]/, /[0-9]/, /[^A-Za-z0-9]/].filter((re) => re.test(v)).length;
  if (classes < 3) throw new ValidationError('Password must mix at least 3 of: lower, upper, digit, symbol');
  return v;
}

function dateValue(src, name, required = false) {
  const v = str(src, name);
  if (!v && !required) return null;
  const m = /^(\d{4})-(\d{2})-(\d{2})$/.exec(v);
  const d = m ? new Date(Date.UTC(+m[1], +m[2] - 1, +m[3])) : null;
  if (!d || d.getUTCFullYear() !== +m[1] || d.getUTCMonth() !== +m[2] - 1 || d.getUTCDate() !== +m[3]) {
    throw new ValidationError(`${name} must be a date YYYY-MM-DD`);
  }
  if (d < new Date(Date.UTC(1900, 0, 1)) || d > new Date()) throw new ValidationError(`${name} out of range`);
  return v;
}

function intId(value, name = 'id') {
  if (typeof value === 'number' && Number.isInteger(value) && value > 0) return value;
  if (typeof value !== 'string' || !/^\d{1,9}$/.test(value) || Number(value) <= 0) {
    throw new ValidationError(`${name} must be a positive integer`);
  }
  return Number(value);
}

/** Score 0-10 with at most 2 decimals. Returned as a string for NUMERIC(4,2). */
function score(src, name = 'score') {
  const v = str(src, name);
  if (!SCORE_RE.test(v) || Number(v) < 0 || Number(v) > 10) {
    throw new ValidationError('Score must be a number between 0 and 10 (max 2 decimals)');
  }
  return v;
}

function roleName(src, name = 'role') {
  const v = str(src, name);
  if (!ROLE_NAMES.includes(v)) throw new ValidationError('Unknown role');
  return v;
}

function searchTerm(src, name = 'q') {
  const v = typeof src[name] === 'string' ? src[name].trim() : '';
  if (v.length > 50) throw new ValidationError('Search term too long (max 50)');
  return v;
}

module.exports = {
  ValidationError, ROLE_NAMES, text, pattern, username, studentCode, email, phone, password,
  dateValue, intId, score, roleName, searchTerm,
};
