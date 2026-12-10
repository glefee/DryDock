-- A local fix is Ansible code written for the fleet, for a rule the baseline
-- cannot fix. It runs as root: a second administrator reviews each version.
CREATE TABLE local_fixes (
    id             uuid        PRIMARY KEY DEFAULT gen_random_uuid(),
    baseline_id    uuid        NOT NULL,
    rule_id        text        NOT NULL,
    version        integer     NOT NULL,
    code           text        NOT NULL,
    sha256         bytea       NOT NULL,
    note           text        NOT NULL,
    created_by     uuid        NOT NULL,
    created_label  text        NOT NULL,
    created_at     timestamptz NOT NULL DEFAULT now(),
    approved_by    uuid,
    approved_label text,
    approved_at    timestamptz,
    retired_label  text,
    retired_at     timestamptz,
    UNIQUE (baseline_id, rule_id, version),
    FOREIGN KEY (baseline_id, rule_id) REFERENCES baseline_rules (baseline_id, rule_id) ON DELETE CASCADE,
    CHECK ((approved_at IS NULL) = (approved_by IS NULL))
);

-- One version at most waits for its review, and one at most is in force.
CREATE UNIQUE INDEX local_fixes_pending ON local_fixes (baseline_id, rule_id) WHERE approved_at IS NULL AND retired_at IS NULL;
CREATE UNIQUE INDEX local_fixes_active ON local_fixes (baseline_id, rule_id) WHERE approved_at IS NOT NULL AND retired_at IS NULL;

ALTER TABLE remediation_rules ADD COLUMN local_fix_id uuid REFERENCES local_fixes (id);
