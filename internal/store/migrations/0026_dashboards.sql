-- When each CVE was found on a machine and when it went away: the findings
-- are recomputed, this keeps their history for trends and fix delays.
CREATE TABLE vuln_history (
    machine_id  uuid        NOT NULL REFERENCES machines (id) ON DELETE CASCADE,
    cve         text        NOT NULL,
    severity    text        NOT NULL,
    first_seen  timestamptz NOT NULL,
    resolved_at timestamptz,
    PRIMARY KEY (machine_id, cve, first_seen),
    CHECK (resolved_at IS NULL OR resolved_at >= first_seen)
);

CREATE UNIQUE INDEX vuln_history_open ON vuln_history (machine_id, cve) WHERE resolved_at IS NULL;
CREATE INDEX vuln_history_resolved ON vuln_history (resolved_at) WHERE resolved_at IS NOT NULL;

-- What is found today stands as found when it was last computed.
INSERT INTO vuln_history (machine_id, cve, severity, first_seen)
SELECT fd.machine_id, c.cve,
       (array_agg(a.severity ORDER BY CASE a.severity WHEN 'critical' THEN 4 WHEN 'high' THEN 3 WHEN 'medium' THEN 2 WHEN 'low' THEN 1 ELSE 0 END DESC))[1],
       coalesce(min(m.vulns_at), now())
FROM findings fd
JOIN advisories a ON a.id = fd.advisory_id
JOIN machines m ON m.id = fd.machine_id
CROSS JOIN LATERAL unnest(CASE WHEN cardinality(a.cves) = 0 THEN ARRAY[a.id] ELSE a.cves END) AS c(cve)
GROUP BY fd.machine_id, c.cve;

-- A dashboard a user built. The default dashboards live in the code.
CREATE TABLE dashboards (
    id          uuid        PRIMARY KEY DEFAULT gen_random_uuid(),
    name        text        NOT NULL,
    description text        NOT NULL DEFAULT '',
    owner_id    uuid        NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    owner_label text        NOT NULL,
    shared      boolean     NOT NULL DEFAULT false,
    cards       jsonb       NOT NULL,
    created_at  timestamptz NOT NULL DEFAULT now(),
    updated_at  timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX dashboards_owner ON dashboards (owner_id);
CREATE INDEX dashboards_shared ON dashboards (lower(name)) WHERE shared;
