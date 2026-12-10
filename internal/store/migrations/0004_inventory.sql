-- private_key is sealed by the application; the database never sees it in clear.
CREATE TABLE ssh_identities (
    id          uuid        PRIMARY KEY,
    name        text        NOT NULL UNIQUE,
    public_key  text        NOT NULL,
    fingerprint text        NOT NULL,
    private_key bytea       NOT NULL,
    created_at  timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE machine_groups (
    id          uuid        PRIMARY KEY DEFAULT gen_random_uuid(),
    name        text        NOT NULL UNIQUE,
    description text        NOT NULL DEFAULT '',
    created_at  timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE machines (
    id                 uuid        PRIMARY KEY DEFAULT gen_random_uuid(),
    name               text        NOT NULL,
    address            text        NOT NULL,
    port               integer     NOT NULL DEFAULT 22 CHECK (port BETWEEN 1 AND 65535),
    username           text        NOT NULL,
    identity_id        uuid        NOT NULL REFERENCES ssh_identities (id),
    description        text        NOT NULL DEFAULT '',
    tags               text[]      NOT NULL DEFAULT '{}',
    host_key           text,
    presented_host_key text,
    status             text        NOT NULL DEFAULT 'unknown',
    checked_at         timestamptz,
    sudo_profile       text        NOT NULL DEFAULT 'none',
    os_name            text        NOT NULL DEFAULT '',
    os_version         text        NOT NULL DEFAULT '',
    kernel             text        NOT NULL DEFAULT '',
    arch               text        NOT NULL DEFAULT '',
    created_at         timestamptz NOT NULL DEFAULT now(),
    archived_at        timestamptz
);

CREATE UNIQUE INDEX machines_name ON machines (lower(name)) WHERE archived_at IS NULL;
CREATE INDEX machines_tags ON machines USING gin (tags);

CREATE TABLE machine_group_members (
    machine_id uuid NOT NULL REFERENCES machines (id) ON DELETE CASCADE,
    group_id   uuid NOT NULL REFERENCES machine_groups (id) ON DELETE CASCADE,
    PRIMARY KEY (machine_id, group_id)
);
