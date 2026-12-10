-- A remediation either fixes rules of a report (compliance) or updates
-- packages that have a security fix (update); only the first has a baseline.
ALTER TABLE remediations
    ADD COLUMN kind text NOT NULL DEFAULT 'compliance',
    ALTER COLUMN report_id DROP NOT NULL,
    ALTER COLUMN baseline_id DROP NOT NULL,
    ALTER COLUMN profile_id DROP NOT NULL,
    ADD CONSTRAINT remediations_kind CHECK (kind IN ('compliance', 'update')),
    ADD CONSTRAINT remediations_compliance CHECK ((kind = 'compliance') = (report_id IS NOT NULL AND baseline_id IS NOT NULL AND profile_id IS NOT NULL));

-- The packages an update raises, and the vulnerabilities that ask for it.
CREATE TABLE remediation_packages (
    remediation_id uuid    NOT NULL REFERENCES remediations (id) ON DELETE CASCADE,
    position       integer NOT NULL,
    package        text    NOT NULL,
    installed      text    NOT NULL,
    fixed          text    NOT NULL,
    cves           text[]  NOT NULL,
    PRIMARY KEY (remediation_id, package)
);

ALTER TABLE jobs
    ALTER COLUMN baseline_id DROP NOT NULL,
    ALTER COLUMN profile_id DROP NOT NULL,
    ADD CONSTRAINT jobs_evaluation_baseline CHECK (kind <> 'evaluation' OR (baseline_id IS NOT NULL AND profile_id IS NOT NULL));
