CREATE TABLE mfa.enrollments (
    id uuid PRIMARY KEY,
    user_id uuid NOT NULL,
    account_name varchar(255) NOT NULL,
    encrypted_seed bytea NOT NULL,
    state varchar(16) NOT NULL CHECK (state IN ('PENDING','CONFIRMED','EXPIRED','EXHAUSTED')),
    attempts integer NOT NULL DEFAULT 0 CHECK (attempts BETWEEN 0 AND 5),
    expires_at timestamptz NOT NULL,
    created_at timestamptz NOT NULL
);
CREATE UNIQUE INDEX one_pending_enrollment ON mfa.enrollments(user_id) WHERE state = 'PENDING';
CREATE TABLE mfa.factors (
    user_id uuid PRIMARY KEY,
    encrypted_seed bytea NOT NULL,
    last_used_step bigint NOT NULL,
    failed_attempts integer NOT NULL DEFAULT 0 CHECK (failed_attempts BETWEEN 0 AND 10),
    locked_until timestamptz,
    enrolled_at timestamptz NOT NULL
);
CREATE TABLE mfa.challenges (
    id uuid PRIMARY KEY,
    user_id uuid NOT NULL REFERENCES mfa.factors(user_id),
    authentication_attempt_id uuid NOT NULL,
    policy varchar(128) NOT NULL,
    state varchar(16) NOT NULL CHECK (state IN ('PENDING','VERIFIED','EXPIRED','EXHAUSTED')),
    attempts integer NOT NULL DEFAULT 0 CHECK (attempts BETWEEN 0 AND 5),
    expires_at timestamptz NOT NULL,
    verified_at timestamptz,
    created_at timestamptz NOT NULL,
    UNIQUE(user_id, authentication_attempt_id)
);
CREATE TABLE mfa.idempotency_records (
    caller varchar(512) NOT NULL,
    operation varchar(64) NOT NULL,
    idempotency_key varchar(128) NOT NULL,
    request_fingerprint bytea NOT NULL,
    encrypted_response bytea NOT NULL,
    created_at timestamptz NOT NULL,
    PRIMARY KEY(caller, operation, idempotency_key)
);
CREATE TABLE mfa.audit_events (
    id uuid PRIMARY KEY,
    caller varchar(512) NOT NULL,
    user_id uuid NOT NULL,
    operation varchar(64) NOT NULL,
    outcome varchar(32) NOT NULL,
    recorded_at timestamptz NOT NULL
);
