-- One accepted authenticator code for one prepared signature. The code itself is never stored.
CREATE TABLE mfa.signing_confirmations (
    id uuid PRIMARY KEY,
    user_id uuid NOT NULL REFERENCES mfa.factors(user_id),
    client_id uuid NOT NULL,
    session_id uuid NOT NULL,
    group_id uuid NOT NULL,
    payload_hash varchar(64) NOT NULL CHECK (payload_hash ~ '^[0-9a-f]{64}$'),
    verified_at timestamptz NOT NULL,
    expires_at timestamptz NOT NULL CHECK (expires_at > verified_at),
    -- Set once the signature matrix has acknowledged the confirmation.
    reported_at timestamptz
);
