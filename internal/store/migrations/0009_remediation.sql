-- authenticated_at is when the identity provider last checked the person's credentials.
ALTER TABLE sessions ADD COLUMN authenticated_at timestamptz;

-- Fixes are kept as the baseline gives them: text segments and references to values.
ALTER TABLE baselines ADD COLUMN fixes_indexed boolean NOT NULL DEFAULT false;
ALTER TABLE baseline_rules
    ADD COLUMN ansible_fix jsonb,
    ADD COLUMN bash_fix    jsonb;

CREATE TABLE baseline_values (
    baseline_id uuid NOT NULL,
    profile_id  text NOT NULL,
    value_id    text NOT NULL,
    value       text NOT NULL,
    PRIMARY KEY (baseline_id, profile_id, value_id),
    FOREIGN KEY (baseline_id, profile_id) REFERENCES baseline_profiles (baseline_id, profile_id) ON DELETE CASCADE
);

-- A remediation is a playbook frozen when it is prepared: what is shown is what runs.
CREATE TABLE remediations (
    id            uuid        PRIMARY KEY DEFAULT gen_random_uuid(),
    machine_id    uuid        NOT NULL REFERENCES machines (id),
    report_id     uuid        NOT NULL REFERENCES reports (id),
    baseline_id   uuid        NOT NULL,
    profile_id    text        NOT NULL,
    playbook      text        NOT NULL,
    sha256        bytea       NOT NULL,
    created_by    text        NOT NULL,
    created_by_id uuid        NOT NULL,
    created_at    timestamptz NOT NULL DEFAULT now(),
    FOREIGN KEY (baseline_id, profile_id) REFERENCES baseline_profiles (baseline_id, profile_id)
);

CREATE INDEX remediations_machine ON remediations (machine_id, created_at DESC);

CREATE TABLE remediation_rules (
    remediation_id uuid    NOT NULL REFERENCES remediations (id) ON DELETE CASCADE,
    rule_id        text    NOT NULL,
    position       integer NOT NULL,
    included       boolean NOT NULL,
    reason         text    NOT NULL DEFAULT '',
    PRIMARY KEY (remediation_id, rule_id),
    CHECK (reason IN ('', 'waived', 'no_fix'))
);

ALTER TABLE jobs
    ADD COLUMN remediation_id uuid REFERENCES remediations (id),
    ADD COLUMN output         text NOT NULL DEFAULT '',
    ADD CONSTRAINT jobs_kind CHECK (kind IN ('evaluation', 'check', 'apply')),
    ADD CONSTRAINT jobs_remediation CHECK ((kind = 'evaluation') = (remediation_id IS NULL));

-- One simulation or application at a time per machine.
CREATE UNIQUE INDEX jobs_one_change_per_machine ON jobs (machine_id) WHERE status IN ('queued', 'running') AND kind <> 'evaluation';
CREATE INDEX jobs_remediation ON jobs (remediation_id, created_at) WHERE remediation_id IS NOT NULL;
