-- secret is sealed by the application; config holds no secret.
CREATE TABLE inventory_sources (
    id                 uuid        PRIMARY KEY,
    name               text        NOT NULL UNIQUE,
    kind               text        NOT NULL,
    config             jsonb       NOT NULL DEFAULT '{}',
    secret             bytea,
    identity_id        uuid        NOT NULL REFERENCES ssh_identities (id),
    username           text        NOT NULL,
    port               integer     NOT NULL DEFAULT 22 CHECK (port BETWEEN 1 AND 65535),
    interval_minutes   integer     NOT NULL DEFAULT 0 CHECK (interval_minutes >= 0),
    archive_after_days integer     NOT NULL DEFAULT 30 CHECK (archive_after_days >= 0),
    last_sync_at       timestamptz,
    last_status        text        NOT NULL DEFAULT 'never',
    last_error         text        NOT NULL DEFAULT '',
    last_summary       jsonb       NOT NULL DEFAULT '{}',
    created_at         timestamptz NOT NULL DEFAULT now()
);

ALTER TABLE machines
    ADD COLUMN source_id     uuid REFERENCES inventory_sources (id),
    ADD COLUMN source_ref    text,
    ADD COLUMN source_tags   text[] NOT NULL DEFAULT '{}',
    ADD COLUMN missing_since timestamptz,
    ADD CONSTRAINT machines_source_ref_set CHECK ((source_id IS NULL) = (source_ref IS NULL));

CREATE UNIQUE INDEX machines_source_ref ON machines (source_id, source_ref) WHERE source_id IS NOT NULL;

ALTER TABLE machine_group_members ADD COLUMN from_source boolean NOT NULL DEFAULT false;
