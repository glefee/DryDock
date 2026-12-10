-- The SSH certificate authority of Drydock: it signs a short-lived user
-- certificate for each connection of an identity that is certified. Its
-- private key is sealed like those of the identities. One is in force.
CREATE TABLE ssh_authorities (
    id          uuid        PRIMARY KEY,
    public_key  text        NOT NULL,
    fingerprint text        NOT NULL,
    private_key bytea       NOT NULL,
    created_by  text        NOT NULL,
    created_at  timestamptz NOT NULL DEFAULT now(),
    retired_at  timestamptz
);

CREATE UNIQUE INDEX ssh_authorities_in_force ON ssh_authorities ((true)) WHERE retired_at IS NULL;

ALTER TABLE ssh_identities ADD COLUMN certified boolean NOT NULL DEFAULT false;
