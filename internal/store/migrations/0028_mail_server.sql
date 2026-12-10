-- The mail server set from the console; the environment, when set, wins.
-- password is sealed; singleton keeps a single row.
CREATE TABLE mail_server (
    id          uuid        PRIMARY KEY DEFAULT gen_random_uuid(),
    singleton   boolean     NOT NULL DEFAULT true UNIQUE CHECK (singleton),
    host        text        NOT NULL,
    port        integer     NOT NULL CHECK (port BETWEEN 1 AND 65535),
    security    text        NOT NULL CHECK (security IN ('starttls', 'tls')),
    username    text        NOT NULL DEFAULT '',
    password    bytea,
    sender      text        NOT NULL,
    notify      text        NOT NULL DEFAULT '',
    ca_pem      text        NOT NULL DEFAULT '',
    updated_by  text        NOT NULL,
    updated_at  timestamptz NOT NULL DEFAULT now()
);

-- A secret a pending change carries, sealed, such as a mail password.
ALTER TABLE auth_changes ADD COLUMN sealed bytea;
