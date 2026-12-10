-- Settings an administrator changes from the console. One row per setting;
-- an absent row means the default.
CREATE TABLE settings (
    key         text        PRIMARY KEY CHECK (key IN ('webhook_private_networks')),
    value       jsonb       NOT NULL,
    updated_by  text        NOT NULL,
    updated_at  timestamptz NOT NULL DEFAULT now()
);
