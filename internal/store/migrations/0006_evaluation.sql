-- content is the gzipped SCAP data stream, kept as loaded: a version never changes.
CREATE TABLE baselines (
    id           uuid        PRIMARY KEY DEFAULT gen_random_uuid(),
    name         text        NOT NULL,
    benchmark_id text        NOT NULL,
    title        text        NOT NULL,
    version      text        NOT NULL DEFAULT '',
    sha256       bytea       NOT NULL UNIQUE,
    size_bytes   bigint      NOT NULL,
    content      bytea       NOT NULL,
    rule_count   integer     NOT NULL,
    created_by   text        NOT NULL,
    created_at   timestamptz NOT NULL DEFAULT now()
);

CREATE UNIQUE INDEX baselines_name ON baselines (lower(name));

CREATE TABLE baseline_profiles (
    baseline_id   uuid    NOT NULL REFERENCES baselines (id) ON DELETE CASCADE,
    profile_id    text    NOT NULL,
    position      integer NOT NULL,
    title         text    NOT NULL,
    description   text    NOT NULL DEFAULT '',
    rule_count    integer NOT NULL,
    ansible_count integer NOT NULL,
    bash_count    integer NOT NULL,
    PRIMARY KEY (baseline_id, profile_id)
);

CREATE TABLE baseline_rules (
    baseline_id uuid    NOT NULL REFERENCES baselines (id) ON DELETE CASCADE,
    rule_id     text    NOT NULL,
    title       text    NOT NULL,
    severity    text    NOT NULL,
    description text    NOT NULL DEFAULT '',
    rationale   text    NOT NULL DEFAULT '',
    has_ansible boolean NOT NULL,
    has_bash    boolean NOT NULL,
    PRIMARY KEY (baseline_id, rule_id)
);

ALTER TABLE machines
    ADD COLUMN baseline_id uuid,
    ADD COLUMN profile_id  text,
    ADD CONSTRAINT machines_profile FOREIGN KEY (baseline_id, profile_id) REFERENCES baseline_profiles (baseline_id, profile_id),
    ADD CONSTRAINT machines_profile_set CHECK ((baseline_id IS NULL) = (profile_id IS NULL));

ALTER TABLE machine_groups
    ADD COLUMN baseline_id uuid,
    ADD COLUMN profile_id  text,
    ADD CONSTRAINT machine_groups_profile FOREIGN KEY (baseline_id, profile_id) REFERENCES baseline_profiles (baseline_id, profile_id),
    ADD CONSTRAINT machine_groups_profile_set CHECK ((baseline_id IS NULL) = (profile_id IS NULL));

CREATE TABLE jobs (
    id           uuid        PRIMARY KEY DEFAULT gen_random_uuid(),
    kind         text        NOT NULL,
    machine_id   uuid        NOT NULL REFERENCES machines (id),
    baseline_id  uuid        NOT NULL,
    profile_id   text        NOT NULL,
    status       text        NOT NULL DEFAULT 'queued',
    error        text        NOT NULL DEFAULT '',
    requested_by text        NOT NULL,
    attempts     integer     NOT NULL DEFAULT 0,
    created_at   timestamptz NOT NULL DEFAULT now(),
    started_at   timestamptz,
    finished_at  timestamptz,
    FOREIGN KEY (baseline_id, profile_id) REFERENCES baseline_profiles (baseline_id, profile_id),
    CHECK (status IN ('queued', 'running', 'succeeded', 'failed', 'cancelled'))
);

CREATE INDEX jobs_pending ON jobs (created_at) WHERE status IN ('queued', 'running');
CREATE INDEX jobs_machine ON jobs (machine_id, created_at DESC);
-- One evaluation at a time per machine.
CREATE UNIQUE INDEX jobs_one_per_machine ON jobs (machine_id, kind) WHERE status IN ('queued', 'running');

CREATE TABLE reports (
    id          uuid          PRIMARY KEY DEFAULT gen_random_uuid(),
    job_id      uuid          NOT NULL UNIQUE REFERENCES jobs (id),
    machine_id  uuid          NOT NULL REFERENCES machines (id),
    baseline_id uuid          NOT NULL,
    profile_id  text          NOT NULL,
    score       numeric(5, 2) NOT NULL,
    passed      integer       NOT NULL,
    failed      integer       NOT NULL,
    other       integer       NOT NULL,
    started_at  timestamptz   NOT NULL,
    finished_at timestamptz   NOT NULL,
    created_at  timestamptz   NOT NULL DEFAULT now(),
    FOREIGN KEY (baseline_id, profile_id) REFERENCES baseline_profiles (baseline_id, profile_id)
);

CREATE INDEX reports_machine ON reports (machine_id, created_at DESC);

CREATE TABLE report_rules (
    report_id uuid NOT NULL REFERENCES reports (id) ON DELETE CASCADE,
    rule_id   text NOT NULL,
    result    text NOT NULL,
    severity  text NOT NULL,
    PRIMARY KEY (report_id, rule_id)
);
