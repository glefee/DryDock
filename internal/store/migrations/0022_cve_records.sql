-- What the CVE List of MITRE says of the CVEs of the fleet, kept until it
-- is read again. A CVE the list does not know is kept as missing.
CREATE TABLE cve_records (
    cve         text        PRIMARY KEY,
    state       text        NOT NULL CHECK (state IN ('PUBLISHED', 'REJECTED', 'MISSING')),
    assigner    text        NOT NULL DEFAULT '',
    title       text        NOT NULL DEFAULT '',
    description text        NOT NULL DEFAULT '',
    weaknesses  jsonb       NOT NULL DEFAULT '[]',
    refs        jsonb       NOT NULL DEFAULT '[]',
    published   timestamptz,
    updated     timestamptz,
    fetched_at  timestamptz NOT NULL DEFAULT now()
);

-- The stack a finding belongs to: "os", "app:<stack>" or "image".
ALTER TABLE findings ADD COLUMN stack text NOT NULL DEFAULT 'os';
