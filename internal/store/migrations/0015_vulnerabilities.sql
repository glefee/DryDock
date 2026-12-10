-- One row per feed Drydock reads: "Rocky Linux", "kev", "epss".
CREATE TABLE vuln_feeds (
    name       text        PRIMARY KEY,
    fetched_at timestamptz,
    tried_at   timestamptz,
    error      text        NOT NULL DEFAULT '',
    entries    integer     NOT NULL DEFAULT 0,
    -- releases the advisories were kept for, "Rocky Linux:9"
    ecosystems text[]      NOT NULL DEFAULT '{}'
);

CREATE TABLE advisories (
    id        text          PRIMARY KEY,
    feed      text          NOT NULL,
    summary   text          NOT NULL,
    details   text          NOT NULL,
    url       text          NOT NULL,
    severity  text          NOT NULL CHECK (severity IN ('unknown', 'low', 'medium', 'high', 'critical')),
    score     numeric(3, 1) NOT NULL,
    published timestamptz,
    cves      text[]        NOT NULL
);

CREATE INDEX advisories_feed ON advisories (feed);
CREATE INDEX advisories_cves ON advisories USING gin (cves);

CREATE TABLE advisory_packages (
    advisory_id text NOT NULL REFERENCES advisories (id) ON DELETE CASCADE,
    ecosystem   text NOT NULL,
    package     text NOT NULL,
    introduced  text NOT NULL,
    fixed       text NOT NULL
);

CREATE INDEX advisory_packages_lookup ON advisory_packages (ecosystem, package);
CREATE INDEX advisory_packages_advisory ON advisory_packages (advisory_id);

-- What is known of a CVE besides its advisories.
CREATE TABLE cve_scores (
    cve        text    PRIMARY KEY,
    epss       real,
    percentile real,
    kev        boolean NOT NULL DEFAULT false,
    kev_added  date,
    kev_name   text    NOT NULL DEFAULT '',
    ransomware boolean NOT NULL DEFAULT false
);

-- A finding is an advisory that applies to a package of a machine, or of
-- an image of a machine. Findings are recomputed, never edited.
CREATE TABLE findings (
    machine_id  uuid NOT NULL REFERENCES machines (id) ON DELETE CASCADE,
    advisory_id text NOT NULL REFERENCES advisories (id) ON DELETE CASCADE,
    package     text NOT NULL,
    installed   text NOT NULL,
    fixed       text NOT NULL,
    image_id    text NOT NULL DEFAULT '',
    image       text NOT NULL DEFAULT '',
    PRIMARY KEY (machine_id, advisory_id, package, image_id)
);

CREATE INDEX findings_advisory ON findings (advisory_id);

ALTER TABLE machines ADD COLUMN vulns_at timestamptz;

-- An accepted risk: a CVE one chooses not to fix on a machine or a group,
-- for a written reason and until a date. Same rules as a waiver.
CREATE TABLE risk_acceptances (
    id              uuid        PRIMARY KEY DEFAULT gen_random_uuid(),
    cve             text        NOT NULL,
    machine_id      uuid        REFERENCES machines (id) ON DELETE CASCADE,
    group_id        uuid        REFERENCES machine_groups (id) ON DELETE CASCADE,
    justification   text        NOT NULL,
    expires_at      timestamptz NOT NULL,
    requested_by    uuid        NOT NULL,
    requested_label text        NOT NULL,
    approved_by     uuid,
    approved_label  text,
    approved_at     timestamptz,
    revoked_label   text,
    revoked_at      timestamptz,
    created_at      timestamptz NOT NULL DEFAULT now(),
    CHECK ((machine_id IS NULL) <> (group_id IS NULL))
);

CREATE INDEX risk_acceptances_cve ON risk_acceptances (cve);
