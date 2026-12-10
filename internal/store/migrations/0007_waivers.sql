ALTER TABLE baseline_rules
    ADD COLUMN groups text[]           NOT NULL DEFAULT '{}',
    ADD COLUMN weight double precision NOT NULL DEFAULT 1;

-- A waiver takes a failed rule out of the score of a machine, or of the
-- machines of a group, until it expires. It counts once someone other than
-- its author has approved it.
CREATE TABLE waivers (
    id              uuid        PRIMARY KEY DEFAULT gen_random_uuid(),
    baseline_id     uuid        NOT NULL,
    rule_id         text        NOT NULL,
    machine_id      uuid        REFERENCES machines (id),
    group_id        uuid        REFERENCES machine_groups (id) ON DELETE CASCADE,
    justification   text        NOT NULL CHECK (length(btrim(justification)) >= 10),
    expires_at      timestamptz NOT NULL,
    requested_by    uuid        NOT NULL REFERENCES users (id),
    requested_label text        NOT NULL,
    approved_by     uuid        REFERENCES users (id),
    approved_label  text,
    approved_at     timestamptz,
    revoked_label   text,
    revoked_at      timestamptz,
    created_at      timestamptz NOT NULL DEFAULT now(),
    FOREIGN KEY (baseline_id, rule_id) REFERENCES baseline_rules (baseline_id, rule_id),
    CHECK ((machine_id IS NULL) <> (group_id IS NULL)),
    CHECK ((approved_by IS NULL) = (approved_at IS NULL)),
    CHECK (approved_by IS NULL OR approved_by <> requested_by),
    CHECK (expires_at > created_at)
);

CREATE INDEX waivers_rule ON waivers (baseline_id, rule_id);
