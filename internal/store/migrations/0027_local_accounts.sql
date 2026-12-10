-- Accounts of Drydock itself, beside those of the identity provider. A local
-- account has the issuer 'drydock:local' and its user name as subject.
ALTER TABLE users
    ADD COLUMN role          text CHECK (role IN ('viewer', 'operator', 'admin')),
    ADD COLUMN last_role     text CHECK (last_role IN ('viewer', 'operator', 'admin')),
    ADD COLUMN password_hash text,
    ADD COLUMN totp_secret   bytea,
    ADD COLUMN totp_step     bigint      NOT NULL DEFAULT 0,
    ADD COLUMN failed_logins integer     NOT NULL DEFAULT 0,
    ADD COLUMN locked_until  timestamptz;

-- The role a person last signed in with tells who the administrators are.
UPDATE users u SET last_role = s.role
FROM (SELECT DISTINCT ON (user_id) user_id, role FROM sessions ORDER BY user_id, created_at DESC) s
WHERE s.user_id = u.id;

-- A one-time link to choose a password and a second factor. id_hash holds
-- the SHA-256 of the secret; totp_secret, sealed, is the factor offered.
CREATE TABLE credential_links (
    id_hash     bytea       PRIMARY KEY,
    user_id     uuid        NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    purpose     text        NOT NULL CHECK (purpose IN ('enroll', 'reset')),
    created_by  text        NOT NULL,
    created_at  timestamptz NOT NULL DEFAULT now(),
    expires_at  timestamptz NOT NULL,
    used_at     timestamptz,
    totp_secret bytea
);

CREATE INDEX credential_links_user ON credential_links (user_id);

-- A password checked, waiting for the second factor.
CREATE TABLE login_challenges (
    id_hash    bytea       PRIMARY KEY,
    user_id    uuid        NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    expires_at timestamptz NOT NULL
);

-- A change of the authentication, applied or waiting for a second
-- administrator. People are kept by identifier and label, so that the history
-- outlives their accounts.
CREATE TABLE auth_changes (
    id            uuid        PRIMARY KEY,
    action        text        NOT NULL,
    target_id     uuid,
    target_label  text        NOT NULL DEFAULT '',
    payload       jsonb       NOT NULL DEFAULT '{}',
    proposed_by   uuid        NOT NULL,
    proposer      text        NOT NULL,
    proposed_at   timestamptz NOT NULL DEFAULT now(),
    expires_at    timestamptz NOT NULL,
    decided_by    uuid,
    decider       text        NOT NULL DEFAULT '',
    decided_at    timestamptz,
    outcome       text        NOT NULL DEFAULT 'pending' CHECK (outcome IN ('pending', 'approved', 'rejected', 'expired'))
);

CREATE INDEX auth_changes_pending ON auth_changes (proposed_at) WHERE outcome = 'pending';

ALTER TABLE settings
    DROP CONSTRAINT settings_key_check,
    ADD CONSTRAINT settings_key_check CHECK (key IN ('webhook_private_networks', 'compliance_target', 'local_accounts'));
