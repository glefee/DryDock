-- Single row identifying this installation.
CREATE TABLE instance (
    singleton   boolean     PRIMARY KEY DEFAULT true CHECK (singleton),
    instance_id uuid        NOT NULL DEFAULT gen_random_uuid(),
    created_at  timestamptz NOT NULL DEFAULT now()
);

INSERT INTO instance DEFAULT VALUES;
