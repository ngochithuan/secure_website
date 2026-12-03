-- =====================================================================
-- Least-privilege grants for the runtime application account.
-- Run as uni_owner after schema.sql. Variable :app_user is supplied by
-- database/setup_db.sh (psql -v app_user=...).
--
-- The application account:
--   * is NOT the owner of any object, so it cannot ALTER/DROP anything
--   * has no CREATE privilege on any schema
--   * cannot DELETE users, students, grades or audit records
--   * can only INSERT/SELECT on the audit log (append-only)
--   * can only UPDATE the specific columns it needs
-- =====================================================================
SET search_path = uni;

REVOKE ALL ON SCHEMA uni FROM PUBLIC;
REVOKE ALL ON ALL TABLES IN SCHEMA uni FROM PUBLIC;
GRANT USAGE ON SCHEMA uni TO :"app_user";

-- Access-control configuration: read-only
GRANT SELECT ON roles, permissions, role_permissions, role_conflicts TO :"app_user";

-- Users: create, read, and only toggle status / lockout counters
GRANT SELECT, INSERT ON users TO :"app_user";
GRANT UPDATE (is_active, failed_logins, locked_until) ON users TO :"app_user";

-- Role assignment
GRANT SELECT, INSERT, DELETE ON user_roles TO :"app_user";

-- Sessions: create, read, touch and revoke (no DELETE)
GRANT SELECT, INSERT ON sessions TO :"app_user";
GRANT UPDATE (last_seen_at, revoked_at) ON sessions TO :"app_user";

-- Student records: create/read/update, no DELETE
GRANT SELECT, INSERT ON students TO :"app_user";
GRANT UPDATE (full_name, date_of_birth, email, phone, address, updated_at) ON students TO :"app_user";

-- Courses: read-only for the app
GRANT SELECT ON courses, course_assignments TO :"app_user";

-- Enrollment management
GRANT SELECT, INSERT, DELETE ON enrollments TO :"app_user";

-- Grades: create/update score, no DELETE
GRANT SELECT, INSERT ON grades TO :"app_user";
GRANT UPDATE (score, updated_by, updated_at) ON grades TO :"app_user";

-- Audit log: append-only
GRANT SELECT, INSERT ON audit_log TO :"app_user";

-- Sequences needed for INSERTs
GRANT USAGE ON SEQUENCE users_id_seq, students_id_seq, enrollments_id_seq,
                        audit_log_id_seq TO :"app_user";
