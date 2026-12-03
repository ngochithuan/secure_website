-- =====================================================================
-- University Records System - database schema (PostgreSQL >= 13)
--
-- Run as the schema OWNER role (uni_owner), NOT as the application role.
-- database/setup_db.sh creates the roles, the database and then runs:
--   schema.sql  ->  seed-data.sql  ->  grants (end of this file)
--
-- Two database accounts are used:
--   uni_owner : owns the schema (DDL). Used only by setup/migration.
--   uni_app   : used by the web application at runtime. Gets ONLY the
--               DML privileges it needs (least privilege), and can only
--               INSERT/SELECT on the audit log (append-only).
-- Passwords for both accounts come from .env and are NEVER stored here.
-- =====================================================================

SET client_min_messages = warning;

DROP SCHEMA IF EXISTS uni CASCADE;
CREATE SCHEMA uni;
SET search_path = uni;

-- ---------------------------------------------------------------------
-- Roles, permissions and access-control configuration
-- ---------------------------------------------------------------------
CREATE TABLE roles (
    id          SMALLSERIAL PRIMARY KEY,
    name        VARCHAR(32)  NOT NULL UNIQUE,
    description VARCHAR(200) NOT NULL
);

CREATE TABLE permissions (
    id          SMALLSERIAL PRIMARY KEY,
    code        VARCHAR(64)  NOT NULL UNIQUE,     -- e.g. grade:write_assigned
    description VARCHAR(200) NOT NULL
);

-- Explicit allow-list. Anything not listed here is denied (default deny).
CREATE TABLE role_permissions (
    role_id       SMALLINT NOT NULL REFERENCES roles(id),
    permission_id SMALLINT NOT NULL REFERENCES permissions(id),
    scope         VARCHAR(100) NOT NULL,          -- human-readable scope / condition
    PRIMARY KEY (role_id, permission_id)
);

-- Static separation-of-duties constraints: a user may not hold both roles.
CREATE TABLE role_conflicts (
    role_a  SMALLINT NOT NULL REFERENCES roles(id),
    role_b  SMALLINT NOT NULL REFERENCES roles(id),
    reason  VARCHAR(200) NOT NULL,
    PRIMARY KEY (role_a, role_b),
    CHECK (role_a < role_b)
);

-- ---------------------------------------------------------------------
-- Users, role assignment, sessions
-- ---------------------------------------------------------------------
CREATE TABLE users (
    id              SERIAL PRIMARY KEY,
    username        VARCHAR(32)  NOT NULL UNIQUE
                    CHECK (username ~ '^[a-z0-9._-]{3,32}$'),
    password_hash   VARCHAR(255) NOT NULL
                    CHECK (password_hash LIKE '$argon2id$%'),   -- never plaintext
    full_name       VARCHAR(100) NOT NULL,
    is_active       BOOLEAN      NOT NULL DEFAULT TRUE,
    failed_logins   SMALLINT     NOT NULL DEFAULT 0,
    locked_until    TIMESTAMPTZ,
    created_at      TIMESTAMPTZ  NOT NULL DEFAULT now(),
    created_by      INTEGER REFERENCES users(id)
);

CREATE TABLE user_roles (
    user_id     INTEGER  NOT NULL REFERENCES users(id),
    role_id     SMALLINT NOT NULL REFERENCES roles(id),
    assigned_by INTEGER  REFERENCES users(id),
    assigned_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (user_id, role_id)
);

-- Server-side sessions. Only a SHA-256 of the session token is stored, so
-- a leaked table does not give usable session tokens.
CREATE TABLE sessions (
    token_hash   CHAR(64)    PRIMARY KEY,
    user_id      INTEGER     NOT NULL REFERENCES users(id),
    csrf_token   CHAR(64)    NOT NULL,
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_seen_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at   TIMESTAMPTZ NOT NULL,
    revoked_at   TIMESTAMPTZ
);
CREATE INDEX sessions_user_idx ON sessions(user_id);

-- ---------------------------------------------------------------------
-- Academic data
-- ---------------------------------------------------------------------
CREATE TABLE students (
    id            SERIAL PRIMARY KEY,
    user_id       INTEGER UNIQUE REFERENCES users(id),   -- owner of the record
    student_code  VARCHAR(16)  NOT NULL UNIQUE CHECK (student_code ~ '^[A-Z0-9]{4,16}$'),
    full_name     VARCHAR(100) NOT NULL,
    date_of_birth DATE,
    email         VARCHAR(120),
    phone         VARCHAR(20),
    address       VARCHAR(200),
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at    TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE courses (
    id      SERIAL PRIMARY KEY,
    code    VARCHAR(16)  NOT NULL UNIQUE CHECK (code ~ '^[A-Z0-9]{3,16}$'),
    title   VARCHAR(120) NOT NULL,
    credits SMALLINT     NOT NULL CHECK (credits BETWEEN 1 AND 10)
);

-- Which lecturer teaches which course (basis for lecturer scope checks).
CREATE TABLE course_assignments (
    course_id        INTEGER NOT NULL REFERENCES courses(id),
    lecturer_user_id INTEGER NOT NULL REFERENCES users(id),
    PRIMARY KEY (course_id, lecturer_user_id)
);

CREATE TABLE enrollments (
    id          SERIAL PRIMARY KEY,
    student_id  INTEGER NOT NULL REFERENCES students(id),
    course_id   INTEGER NOT NULL REFERENCES courses(id),
    enrolled_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    enrolled_by INTEGER REFERENCES users(id),
    UNIQUE (student_id, course_id)
);

CREATE TABLE grades (
    enrollment_id INTEGER PRIMARY KEY REFERENCES enrollments(id),
    score         NUMERIC(4,2) NOT NULL CHECK (score >= 0 AND score <= 10),
    updated_by    INTEGER NOT NULL REFERENCES users(id),
    updated_at    TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- ---------------------------------------------------------------------
-- Security audit log (append-only + hash chain)
-- ---------------------------------------------------------------------
CREATE TABLE audit_log (
    id             BIGSERIAL PRIMARY KEY,
    ts             TIMESTAMPTZ  NOT NULL DEFAULT clock_timestamp(),
    actor_user_id  INTEGER,
    actor_username VARCHAR(32),
    event_type     VARCHAR(48)  NOT NULL,
    target         VARCHAR(120),
    result         VARCHAR(16)  NOT NULL CHECK (result IN ('SUCCESS','FAILURE','DENIED')),
    details        JSONB        NOT NULL DEFAULT '{}'::jsonb,
    source_ip      VARCHAR(45),
    prev_hash      CHAR(64)     NOT NULL,
    entry_hash     CHAR(64)     NOT NULL UNIQUE
);
CREATE INDEX audit_log_event_idx ON audit_log(event_type);

-- Defence in depth: even a role that somehow obtains UPDATE/DELETE cannot
-- rewrite history. (TRUNCATE is blocked by a statement-level trigger.)
CREATE FUNCTION audit_log_block_modification() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'audit_log is append-only (% blocked)', TG_OP
        USING ERRCODE = 'insufficient_privilege';
END;
$$;

CREATE TRIGGER audit_log_no_update_delete
    BEFORE UPDATE OR DELETE ON audit_log
    FOR EACH ROW EXECUTE FUNCTION audit_log_block_modification();

CREATE TRIGGER audit_log_no_truncate
    BEFORE TRUNCATE ON audit_log
    FOR EACH STATEMENT EXECUTE FUNCTION audit_log_block_modification();

-- ---------------------------------------------------------------------
-- Reference data: roles, permissions, matrix, SoD conflicts
-- ---------------------------------------------------------------------
INSERT INTO roles (name, description) VALUES
 ('STUDENT',   'Views own profile, enrollment and grades; updates own contact information'),
 ('LECTURER',  'Views students in assigned courses; creates/updates grades for assigned courses'),
 ('REGISTRAR', 'Creates/updates student records; manages enrollment; views grades (read-only)'),
 ('AUDITOR',   'Reads audit logs and access-control configuration (read-only)'),
 ('ADMIN',     'Manages user accounts and role assignments; no access to academic records');

INSERT INTO permissions (code, description) VALUES
 ('profile:read_own',          'Read own student profile'),
 ('profile:update_own_contact','Update own email / phone / address'),
 ('enrollment:read_own',       'Read own enrollments'),
 ('grade:read_own',            'Read own grades'),
 ('course:read_assigned',      'Read courses the lecturer is assigned to'),
 ('roster:read_assigned',      'Read roster (students) of assigned courses'),
 ('grade:read_assigned',       'Read grades in assigned courses'),
 ('grade:write_assigned',      'Create/update grades in assigned courses'),
 ('student:read_all',          'Read all student records'),
 ('student:create',            'Create student records'),
 ('student:update',            'Update student records'),
 ('course:read_all',           'Read all courses and rosters'),
 ('enrollment:manage',         'Create / remove enrollments'),
 ('grade:read_all',            'Read all grades (read-only)'),
 ('audit:read',                'Read the security audit log'),
 ('acl:read',                  'Read access-control configuration'),
 ('user:manage',               'Create, disable and enable user accounts'),
 ('role:assign',               'Assign and remove roles');

INSERT INTO role_permissions (role_id, permission_id, scope)
SELECT r.id, p.id, v.scope
FROM (VALUES
 ('STUDENT',  'profile:read_own',           'own record only (students.user_id = current user)'),
 ('STUDENT',  'profile:update_own_contact', 'own record; fields email, phone, address only'),
 ('STUDENT',  'enrollment:read_own',        'own record only'),
 ('STUDENT',  'grade:read_own',             'own record only'),
 ('LECTURER', 'course:read_assigned',       'courses in course_assignments for current user'),
 ('LECTURER', 'roster:read_assigned',       'assigned courses only'),
 ('LECTURER', 'grade:read_assigned',        'assigned courses only'),
 ('LECTURER', 'grade:write_assigned',       'assigned courses only; never own enrollment'),
 ('REGISTRAR','student:read_all',           'all students'),
 ('REGISTRAR','student:create',             'all students'),
 ('REGISTRAR','student:update',             'all students'),
 ('REGISTRAR','course:read_all',            'all courses'),
 ('REGISTRAR','enrollment:manage',          'all courses'),
 ('REGISTRAR','grade:read_all',             'read-only'),
 ('AUDITOR',  'audit:read',                 'read-only'),
 ('AUDITOR',  'acl:read',                   'read-only'),
 ('ADMIN',    'user:manage',                'cannot disable own account'),
 ('ADMIN',    'role:assign',                'cannot change own roles; SoD conflicts enforced'),
 ('ADMIN',    'acl:read',                   'read-only')
) AS v(role, perm, scope)
JOIN roles r ON r.name = v.role
JOIN permissions p ON p.code = v.perm;

INSERT INTO role_conflicts (role_a, role_b, reason)
SELECT LEAST(a.id, b.id), GREATEST(a.id, b.id), v.reason
FROM (VALUES
 ('AUDITOR', 'ADMIN',     'Administrator must not audit own account/role changes'),
 ('AUDITOR', 'LECTURER',  'Auditor must be independent of grade changes'),
 ('AUDITOR', 'REGISTRAR', 'Auditor must be independent of academic record changes'),
 ('LECTURER','REGISTRAR', 'Enrolling students and grading them must be separate duties')
) AS v(ra, rb, reason)
JOIN roles a ON a.name = v.ra
JOIN roles b ON b.name = v.rb;
