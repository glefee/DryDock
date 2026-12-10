-- Security keys (WebAuthn) a local or directory account adds as a second
-- factor beside its TOTP application. Only the public part is kept.
CREATE TABLE security_keys (
    id             uuid        PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id        uuid        NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    name           text        NOT NULL CHECK (length(name) BETWEEN 1 AND 64),
    credential_id  bytea       NOT NULL UNIQUE,
    credential     jsonb       NOT NULL,
    created_at     timestamptz NOT NULL DEFAULT now(),
    last_used_at   timestamptz
);

CREATE INDEX security_keys_user ON security_keys (user_id);

-- The state of a WebAuthn ceremony between its two requests.
CREATE TABLE key_ceremonies (
    user_id     uuid        NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    purpose     text        NOT NULL CHECK (purpose IN ('register', 'login')),
    session     jsonb       NOT NULL,
    expires_at  timestamptz NOT NULL,
    PRIMARY KEY (user_id, purpose)
);
